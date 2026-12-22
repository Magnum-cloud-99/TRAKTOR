//! Google-style search operators ("dorks"), evaluated locally.
//!
//! TRAKTOR never scrapes Google. The original query is passed to lawful
//! engines/APIs (some understand operators natively) and every returned
//! result is then checked against this parser, so operators also work with
//! engines that do not support them. Retired Google operators are reported
//! as warnings instead of being silently promised.

use crate::results::SearchResult;

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Term(String),
    Phrase(String),
    Wildcard(String),
    Range(f64, f64),
    Around(String, String, usize),
    Field(Field, String),
    AllField(Field, Vec<String>),
    Not(Box<Node>),
    And(Vec<Node>),
    Or(Vec<Node>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Site,
    InUrl,
    InTitle,
    InText,
    FileType,
    Before,
    After,
    ImageSize,
    Src,
    Loc,
    Lang,
}

#[derive(Debug, Clone, Default)]
pub struct DorkQuery {
    root: Option<Node>,
    pub warnings: Vec<String>,
    pub has_operators: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Phrase(String),
    LParen,
    RParen,
    Or,
    Minus,
}

fn tokenize(input: &str) -> Vec<Tok> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            out.push(Tok::LParen);
            i += 1;
            continue;
        }
        if c == ')' {
            out.push(Tok::RParen);
            i += 1;
            continue;
        }
        if c == '|' {
            out.push(Tok::Or);
            i += 1;
            continue;
        }
        if c == '"' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            out.push(Tok::Phrase(chars[start..i].iter().collect()));
            i = (i + 1).min(chars.len());
            continue;
        }
        // Minus is exclusion only at a token boundary (not in "e-mail"/dates).
        if c == '-' && i + 1 < chars.len() && !chars[i + 1].is_whitespace() {
            out.push(Tok::Minus);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '|' {
            // AROUND(n) stays one word; other parentheses are grouping.
            if chars[i] == '(' {
                let so_far: String = chars[start..i].iter().collect();
                if so_far.eq_ignore_ascii_case("around") {
                    while i < chars.len() && chars[i] != ')' {
                        i += 1;
                    }
                    i = (i + 1).min(chars.len());
                    break;
                }
                break;
            }
            if chars[i] == ')' {
                break;
            }
            // site:"..." / intitle:"..." keep the quoted value attached.
            if chars[i] == '"' {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
                break;
            }
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        if word == "OR" {
            out.push(Tok::Or);
        } else if !word.is_empty() {
            out.push(Tok::Word(word));
        }
    }
    out
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    warnings: Vec<String>,
    has_operators: bool,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Option<Node> {
        let mut parts = vec![self.parse_and()?];
        while matches!(self.peek(), Some(Tok::Or)) {
            self.next();
            self.has_operators = true;
            if let Some(n) = self.parse_and() {
                parts.push(n);
            }
        }
        if parts.len() == 1 {
            parts.pop()
        } else {
            Some(Node::Or(parts))
        }
    }

    fn parse_and(&mut self) -> Option<Node> {
        let mut parts = Vec::new();
        while let Some(t) = self.peek() {
            if matches!(t, Tok::Or | Tok::RParen) {
                break;
            }
            if let Some(n) = self.parse_unary() {
                parts.push(n);
            } else {
                break;
            }
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Node::And(parts)),
        }
    }

    fn parse_unary(&mut self) -> Option<Node> {
        match self.next()? {
            Tok::Minus => {
                self.has_operators = true;
                self.parse_unary().map(|n| Node::Not(Box::new(n)))
            }
            Tok::LParen => {
                self.has_operators = true;
                let inner = self.parse_or();
                if matches!(self.peek(), Some(Tok::RParen)) {
                    self.next();
                }
                inner
            }
            Tok::Phrase(p) => {
                self.has_operators = true;
                Some(Node::Phrase(p))
            }
            Tok::Word(w) => self.word_node(w),
            Tok::Or | Tok::RParen => None,
        }
    }

    fn word_node(&mut self, word: String) -> Option<Node> {
        let lower = word.to_lowercase();
        // Retired / unsupported Google operators: warn honestly, drop clause.
        for retired in ["cache:", "link:", "info:", "related:"] {
            if lower.starts_with(retired) {
                self.has_operators = true;
                self.warnings.push(format!(
                    "Operator {} sudah pensiun di Google dan tidak didukung TRAKTOR; klausa diabaikan.",
                    retired.trim_end_matches(':')
                ));
                return Some(Node::Term(String::new()));
            }
        }
        if lower.starts_with('~') || lower.starts_with('+') && lower.len() > 1 {
            self.has_operators = true;
            self.warnings.push(
                "Operator ~/+ sudah pensiun di Google dan tidak didukung TRAKTOR; kata dicari biasa."
                    .into(),
            );
            return Some(Node::Term(word[1..].to_string()));
        }
        // AROUND(n): previous term handled by caller via lookahead below.
        if let Some((name, value)) = lower.split_once(':') {
            let value = value.trim_matches('"').to_string();
            let field = match name {
                "site" => Some(Field::Site),
                "inurl" => Some(Field::InUrl),
                "intitle" => Some(Field::InTitle),
                "intext" => Some(Field::InText),
                "filetype" | "ext" => Some(Field::FileType),
                "before" => Some(Field::Before),
                "after" => Some(Field::After),
                "imagesize" => Some(Field::ImageSize),
                "src" => Some(Field::Src),
                "loc" => Some(Field::Loc),
                "lang" => Some(Field::Lang),
                _ => None,
            };
            if let Some(field) = field {
                self.has_operators = true;
                if matches!(field, Field::Loc | Field::Lang) {
                    self.warnings.push(format!(
                        "Operator {name}: hanya diterapkan bila engine/metadata hasil mendukungnya."
                    ));
                }
                return Some(Node::Field(field, value));
            }
            let all = match name {
                "allintitle" => Some(Field::InTitle),
                "allinurl" => Some(Field::InUrl),
                "allintext" => Some(Field::InText),
                _ => None,
            };
            if let Some(field) = all {
                self.has_operators = true;
                let mut terms = vec![value];
                // allin*: following bare words belong to the operator until
                // another operator/OR/paren/minus appears.
                while let Some(Tok::Word(w)) = self.peek().cloned() {
                    let lw = w.to_lowercase();
                    if lw.contains(':') || lw == "or" {
                        break;
                    }
                    self.next();
                    terms.push(lw);
                }
                return Some(Node::AllField(field, terms));
            }
        }
        // Numeric range a..b
        if let Some((a, b)) = word.split_once("..") {
            if let (Ok(a), Ok(b)) = (a.parse::<f64>(), b.parse::<f64>()) {
                self.has_operators = true;
                return Some(Node::Range(a.min(b), a.max(b)));
            }
        }
        // term AROUND(n) term
        if let Some(Tok::Word(next)) = self.peek().cloned() {
            let ln = next.to_lowercase();
            if let Some(rest) = ln.strip_prefix("around(").and_then(|r| r.strip_suffix(')')) {
                if let Ok(n) = rest.parse::<usize>() {
                    self.next();
                    self.has_operators = true;
                    if let Some(Tok::Word(right)) = self.next() {
                        return Some(Node::Around(lower, right.to_lowercase(), n));
                    }
                }
            }
        }
        if word.contains('*') {
            self.has_operators = true;
            return Some(Node::Wildcard(lower));
        }
        Some(Node::Term(lower))
    }
}

impl DorkQuery {
    pub fn parse(input: &str) -> Self {
        let mut parser = Parser {
            toks: tokenize(input),
            pos: 0,
            warnings: Vec::new(),
            has_operators: false,
        };
        let root = parser.parse_or();
        Self {
            root,
            warnings: parser.warnings,
            has_operators: parser.has_operators,
        }
    }

    /// True when the result satisfies every operator clause. Plain terms are
    /// not re-checked locally (engines already ranked them); only operator
    /// clauses, phrases, exclusions and OR groups constrain results.
    pub fn matches(&self, result: &SearchResult) -> bool {
        match &self.root {
            None => true,
            Some(node) => eval(node, result, true),
        }
    }
}

fn haystack(result: &SearchResult) -> String {
    format!(
        "{} {} {} {}",
        result.title,
        result.content,
        result.url,
        result.raw_content.as_deref().unwrap_or("")
    )
    .to_lowercase()
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    // * matches any run of word characters/spaces within the text.
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match text[pos..].find(part) {
            Some(at) => {
                if i == 0 && at != 0 && !pattern.starts_with('*') {
                    // Allow the pattern to start mid-text at a word edge.
                    let before = &text[..pos + at];
                    if before.chars().last().is_some_and(|c| c.is_alphanumeric()) {
                        return false;
                    }
                }
                pos += at + part.len();
            }
            None => return false,
        }
    }
    true
}

fn numbers_in(text: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_ascii_digit() || (c == '.' && cur.chars().any(|d| d.is_ascii_digit())) {
            cur.push(c);
        } else {
            if let Ok(n) = cur.parse::<f64>() {
                out.push(n);
            }
            cur.clear();
        }
    }
    if let Ok(n) = cur.parse::<f64>() {
        out.push(n);
    }
    out
}

fn host_and_path(url: &str) -> (String, String) {
    let lower = url.to_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), "/".into()),
    };
    (host.split(':').next().unwrap_or("").to_string(), path)
}

fn site_match(value: &str, url: &str) -> bool {
    let v = value
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let (host, path) = host_and_path(url);
    if let Some(tld) = v.strip_prefix('.') {
        // site:.go.id / site:go.id style TLD or suffix scope.
        return host == tld || host.ends_with(&format!(".{tld}"));
    }
    if let Some((domain, want_path)) = v.split_once('/') {
        let domain = domain.trim_start_matches("www.");
        let host_ok = host == domain || host.ends_with(&format!(".{domain}"));
        return host_ok && path.starts_with(&format!("/{want_path}"));
    }
    let domain = v.trim_start_matches("www.");
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn date_of(result: &SearchResult) -> Option<chrono::NaiveDate> {
    let raw = result.published_date.as_deref()?;
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|d| d.date_naive())
        .or_else(|_| chrono::NaiveDate::parse_from_str(&raw[..raw.len().min(10)], "%Y-%m-%d"))
        .ok()
}

fn field_match(field: Field, value: &str, result: &SearchResult) -> bool {
    let url = result.url.to_lowercase();
    let title = result.title.to_lowercase();
    let text = format!(
        "{} {}",
        result.content,
        result.raw_content.as_deref().unwrap_or("")
    )
    .to_lowercase();
    match field {
        Field::Site => site_match(value, &result.url),
        Field::InUrl => url.contains(value),
        Field::InTitle => title.contains(value),
        Field::InText => text.contains(value),
        Field::FileType => {
            let ext = value.trim_start_matches('.');
            let path = url.split(['?', '#']).next().unwrap_or(&url);
            path.ends_with(&format!(".{ext}"))
                || result
                    .metadata
                    .values()
                    .any(|v| v.to_lowercase().contains(ext))
        }
        Field::Before | Field::After => {
            let Ok(want) = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d") else {
                return true; // unparseable date: do not hide results
            };
            match date_of(result) {
                Some(date) => {
                    if field == Field::Before {
                        date < want
                    } else {
                        date > want
                    }
                }
                None => false,
            }
        }
        Field::ImageSize => {
            // imagesize:800x600 — checked against engine metadata when present.
            let Some((w, h)) = value.split_once('x') else {
                return true;
            };
            let meta: String = result
                .metadata
                .values()
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            meta.contains(&format!("{w}x{h}"))
                || (meta.contains(w) && meta.contains(h) && !meta.is_empty())
        }
        Field::Src => {
            // src:domain — image source host (img_src/thumbnail), else page host.
            let img = result
                .img_src
                .as_deref()
                .or(result.thumbnail.as_deref())
                .unwrap_or(&result.url);
            site_match(value, img)
        }
        Field::Loc | Field::Lang => {
            // Only enforceable when metadata carries it; otherwise pass.
            let meta: String = result
                .metadata
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            meta.is_empty() || meta.contains(value)
        }
    }
}

fn eval(node: &Node, result: &SearchResult, top: bool) -> bool {
    match node {
        // Bare terms are ranking input for engines, not a local hard filter,
        // except inside OR groups / exclusions where they carry meaning.
        Node::Term(t) => t.is_empty() || top || haystack(result).contains(t),
        Node::Phrase(p) => haystack(result).contains(&p.to_lowercase()),
        Node::Wildcard(p) => wildcard_match(p, &haystack(result)),
        Node::Range(a, b) => numbers_in(&haystack(result))
            .iter()
            .any(|n| n >= a && n <= b),
        Node::Around(left, right, n) => {
            let words: Vec<String> = haystack(result)
                .split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect();
            let lefts: Vec<usize> = words
                .iter()
                .enumerate()
                .filter(|(_, w)| *w == left)
                .map(|(i, _)| i)
                .collect();
            words
                .iter()
                .enumerate()
                .any(|(i, w)| w == right && lefts.iter().any(|l| l.abs_diff(i) <= n + 1 && *l != i))
        }
        Node::Field(field, value) => field_match(*field, value, result),
        Node::AllField(field, terms) => terms.iter().all(|t| field_match(*field, t, result)),
        Node::Not(inner) => !eval(inner, result, false),
        Node::And(parts) => parts.iter().all(|p| eval(p, result, top)),
        Node::Or(parts) => parts.iter().any(|p| eval(p, result, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(url: &str, title: &str, content: &str) -> SearchResult {
        SearchResult {
            url: url.into(),
            title: title.into(),
            content: content.into(),
            ..Default::default()
        }
    }

    #[test]
    fn phrase_minus_and_or() {
        let q = DorkQuery::parse("\"cctv jalan\" -pemerintah OR kamera");
        assert!(q.has_operators);
        assert!(q.matches(&result("https://a.test/x", "CCTV Jalan Raya", "")));
        assert!(!q.matches(&result("https://a.test/x", "CCTV Jalan pemerintah", "")));
        assert!(q.matches(&result("https://a.test/y", "Kamera kota", "")));
    }

    #[test]
    fn site_domain_subdomain_path_tld() {
        let r = result("https://sub.example.co.id/cctv/live", "x", "");
        assert!(DorkQuery::parse("site:example.co.id").matches(&r));
        assert!(DorkQuery::parse("site:sub.example.co.id").matches(&r));
        assert!(DorkQuery::parse("site:example.co.id/cctv").matches(&r));
        assert!(DorkQuery::parse("site:.co.id").matches(&r));
        assert!(!DorkQuery::parse("site:example.co.id/admin").matches(&r));
        assert!(!DorkQuery::parse("site:other.id").matches(&r));
        // Government is included unless the user excludes it.
        let gov = result("https://dishub.go.id/cctv", "CCTV", "");
        assert!(DorkQuery::parse("cctv").matches(&gov));
        assert!(!DorkQuery::parse("cctv -site:go.id").matches(&gov));
    }

    #[test]
    fn field_operators() {
        let mut r = result(
            "https://a.test/files/laporan-cctv.pdf",
            "Laporan CCTV",
            "isi dokumen kamera",
        );
        r.published_date = Some("2026-06-15".into());
        assert!(DorkQuery::parse("intitle:laporan").matches(&r));
        assert!(DorkQuery::parse("allintitle:laporan cctv").matches(&r));
        assert!(DorkQuery::parse("inurl:files").matches(&r));
        assert!(DorkQuery::parse("allinurl:files laporan").matches(&r));
        assert!(DorkQuery::parse("intext:kamera").matches(&r));
        assert!(DorkQuery::parse("allintext:isi kamera").matches(&r));
        assert!(DorkQuery::parse("filetype:pdf").matches(&r));
        assert!(DorkQuery::parse("ext:pdf").matches(&r));
        assert!(!DorkQuery::parse("filetype:xlsx").matches(&r));
        assert!(DorkQuery::parse("after:2026-01-01").matches(&r));
        assert!(DorkQuery::parse("before:2026-12-31").matches(&r));
        assert!(!DorkQuery::parse("after:2027-01-01").matches(&r));
    }

    #[test]
    fn wildcard_range_around_parens_pipe() {
        let r = result(
            "https://a.test",
            "Harga kamera 1500000 rupiah",
            "cctv online kota",
        );
        assert!(DorkQuery::parse("kam*ra").matches(&r));
        assert!(DorkQuery::parse("1000000..2000000").matches(&r));
        assert!(!DorkQuery::parse("10..20").matches(&r));
        assert!(DorkQuery::parse("cctv AROUND(2) kota").matches(&r));
        assert!(!DorkQuery::parse("cctv AROUND(0) kota").matches(&r));
        assert!(DorkQuery::parse("(cctv | webcam) online").matches(&r));
    }

    #[test]
    fn imagesize_and_src() {
        let mut r = result("https://a.test/img", "foto", "");
        r.img_src = Some("https://cdn.example.com/foto.jpg".into());
        r.metadata.insert("size".into(), "800x600".into());
        assert!(DorkQuery::parse("imagesize:800x600").matches(&r));
        assert!(DorkQuery::parse("src:example.com").matches(&r));
        assert!(!DorkQuery::parse("src:other.com").matches(&r));
    }

    #[test]
    fn retired_operators_warn() {
        let q =
            DorkQuery::parse("cache:a.test link:a.test info:a.test related:a.test ~cctv +kamera");
        assert_eq!(q.warnings.len(), 6);
        assert!(q.warnings.iter().all(|w| w.contains("pensiun")));
    }

    #[test]
    fn combination() {
        let r = result(
            "https://dishub.surabaya.go.id/cctv/index.php",
            "CCTV Surabaya",
            "pantau jalan",
        );
        let q = DorkQuery::parse("site:go.id intitle:cctv inurl:cctv -login (surabaya OR jakarta)");
        assert!(q.matches(&r));
    }
}
