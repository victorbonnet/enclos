//! What enclos has published: every GitHub release of the official
//! repository, listed whole or not at all.
//!
//! Read only, and nothing calls it yet. It asks GitHub's REST API, without
//! signing in, for one fixed repository on one fixed host. A listing that
//! fails, that may lack a release, or that passes a bound is an error, never
//! a shorter list.
//!
//! # It does not say which is newest
//!
//! [`Publications`] is not an offer, and its order means nothing:
//!
//! - No contract enclos relies on gives the order GitHub lists in. Releases
//!   and Dev builds are ordered by build number (`docs/releases.md`), and a
//!   release's build number is in neither its tag nor any other fact here, so
//!   the two cannot be compared from a listing.
//! - Several Dev builds are listed at once: pruning removes them only after
//!   30 days. How one is picked and paired with its archive is not decided.
//! - A tag is what GitHub shows, checked for shape alone. That it names an
//!   enclos release or Dev build, and that its archive is genuine, is for the
//!   caller to establish.
//!
//! # What it assumes of GitHub
//!
//! Not checked against the live API; the tests answer from stand-ins:
//!
//! - `GET /repos/{owner}/{repo}/releases` takes `per_page` up to 100 and
//!   `page` from 1, and leaves drafts out for a caller who is not signed in.
//!   A draft that is listed is kept, marked as one.
//! - A `Link` header names the `next`, `last`, `prev` and `first` pages, at
//!   the address asked or at `/repositories/<number>/releases`. Only page
//!   numbers are read from it, and must agree with the page asked and with
//!   the last page named before: the next request always goes to an address
//!   made here.
//! - Only the last page has fewer than `per_page` releases.
//! - A rate limit is a 429, or a 403 with `retry-after` or with
//!   `x-ratelimit-remaining: 0`.
//!
//! The pages are separate requests, not one snapshot. A release published
//! between two of them repeats a tag, which is refused. One removed between
//! two of them can hide another without a trace, so a complete listing is one
//! GitHub reported whole, not proof that a release does not exist.

use std::collections::HashSet;
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::de::{Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use ureq::http::{HeaderMap, Response};

use crate::model::Timestamp;

pub(super) const ORIGIN: &str = "https://api.github.com/";
pub(super) const REPOSITORY: &str = "victorbonnet/enclos";
const RELEASES: &str = "repos/victorbonnet/enclos/releases";
/// The releases asked for on a page, and the most read from one.
const PER_PAGE: usize = 100;

/// The longest one request may take, and all of them together.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// With `PER_PAGE`, this also bounds the releases kept.
const MAX_PAGES: u32 = 10;
/// The largest page read. Each release carries its notes and its six files.
const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TAG_BYTES: usize = 255;

/// What GitHub says of one release. Not a verified identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub tag: String,
    pub draft: bool,
    pub prerelease: bool,
    pub published_at: Option<Timestamp>,
}

/// Every release GitHub reported, in no meaningful order. Only a complete
/// listing becomes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publications(Vec<Publication>);

impl Publications {
    pub fn iter(&self) -> std::slice::Iter<'_, Publication> {
        self.0.iter()
    }
}

/// Why there is no complete listing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListingError {
    #[error("cannot reach GitHub: {0}")]
    Unreachable(String),
    #[error("GitHub did not answer in time")]
    TimedOut,
    #[error("GitHub's rate limit is reached")]
    RateLimited,
    #[error("GitHub answered HTTP {0}")]
    Status(u16),
    #[error("GitHub's answer is too large")]
    TooLarge,
    #[error("GitHub lists more releases than enclos reads")]
    TooMany,
    #[error("GitHub's list of releases is malformed")]
    Malformed,
    #[error("GitHub's links between pages are malformed")]
    Pagination,
    #[error("GitHub's list of releases is incomplete or changed while it was read")]
    Incomplete,
}

use ListingError::{
    Incomplete, Malformed, Pagination, RateLimited, Status, TimedOut, TooLarge, TooMany,
    Unreachable,
};

pub(crate) type Answer = Response<Vec<u8>>;

pub(crate) struct Ask<'a> {
    pub url: &'a str,
    pub accept: &'static str,
    pub limit: usize,
}

impl<'a> Ask<'a> {
    pub(crate) fn page(url: &'a str) -> Self {
        Self {
            url,
            accept: "application/vnd.github+json",
            limit: MAX_PAGE_BYTES,
        }
    }
}

/// Lists every release of the official repository, within the bounds above.
pub fn list() -> Result<Publications, ListingError> {
    let agent = agent();
    list_with(TOTAL_TIMEOUT, |url, timeout| get_page(&agent, url, timeout))
}

/// HTTPS only, and a redirect is an answer like any other, never followed.
pub(crate) fn agent() -> ureq::Agent {
    #[allow(deprecated)] // As for push (`bridge::push`): enclos pins ring.
    let provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        // Names the program, not its version or its host.
        .user_agent("enclos")
        .tls_config(tls)
        .build()
        .into()
}

pub(crate) fn get(
    agent: &ureq::Agent,
    ask: Ask<'_>,
    timeout: Duration,
) -> Result<Answer, ListingError> {
    let failed = |error| match error {
        ureq::Error::Timeout(_) => TimedOut,
        error => Unreachable(error.to_string()),
    };
    let answer = agent
        .get(ask.url)
        .header("Accept", ask.accept)
        .config()
        .timeout_global(Some(timeout))
        .build()
        .call()
        .map_err(failed)?;
    let (parts, body) = answer.into_parts();
    let mut bytes = Vec::new();
    body.into_reader()
        .take(ask.limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| failed(error.into()))?;
    Ok(Response::from_parts(parts, bytes))
}

fn get_page(agent: &ureq::Agent, url: &str, timeout: Duration) -> Result<Answer, ListingError> {
    get(agent, Ask::page(url), timeout)
}

fn page_url(page: u32) -> String {
    format!("{ORIGIN}{RELEASES}?per_page={PER_PAGE}&page={page}")
}

/// Asks `get` for each page in turn. `get` is given the address and the
/// longest it may take.
pub(crate) fn list_with(
    total: Duration,
    mut get: impl FnMut(&str, Duration) -> Result<Answer, ListingError>,
) -> Result<Publications, ListingError> {
    let started = Instant::now();
    let mut tags = HashSet::new();
    let mut publications = Vec::new();
    // The highest page GitHub has said there is.
    let mut promised = 1;
    // The last page, once GitHub has named one.
    let mut declared_last = None;
    for page in 1..=MAX_PAGES {
        let left = total.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(TimedOut);
        }
        let answer = get(&page_url(page), left.min(REQUEST_TIMEOUT))?;
        if started.elapsed() > total {
            return Err(TimedOut);
        }
        check_status(&answer)?;
        if answer.body().len() > MAX_PAGE_BYTES {
            return Err(TooLarge);
        }
        let links = links(answer.headers(), page, promised)?;
        // Checked here because serde_json does not check the text it ignores.
        let body = std::str::from_utf8(answer.body()).map_err(|_| Malformed)?;
        let Records(records) = serde_json::from_str(body).map_err(|_| Malformed)?;

        // Another last page, or one after it: the list changed meanwhile.
        if let Some(declared) = declared_last
            && (links.last.is_some_and(|last| last != declared)
                || links.next.is_some_and(|next| next > declared))
        {
            return Err(Incomplete);
        }
        declared_last = declared_last.or(links.last);

        let was_promised = page <= promised;
        promised = promised
            .max(links.next.unwrap_or(1))
            .max(links.last.unwrap_or(1));
        if !was_promised {
            // Asked only to confirm that the full page before it was the last.
            return if records.is_empty() && promised < page {
                Ok(Publications(publications))
            } else {
                Err(Incomplete)
            };
        }
        if promised > MAX_PAGES {
            return Err(TooMany);
        }
        // Only a repository without releases has an empty page.
        if records.is_empty() && promised > 1 {
            return Err(Incomplete);
        }
        let full = records.len() == PER_PAGE;
        // Only the last page may be short: this one lacks a release.
        if !full && links.next.is_some() {
            return Err(Incomplete);
        }
        for record in records {
            let publication = record.publication()?;
            // A release published meanwhile moves the others down a page.
            if !tags.insert(publication.tag.clone()) {
                return Err(Incomplete);
            }
            publications.push(publication);
        }
        if links.next.is_none() {
            if page < promised {
                return Err(Incomplete);
            }
            if !full {
                return Ok(Publications(publications));
            }
        }
    }
    Err(TooMany)
}

pub(crate) fn check_status(answer: &Answer) -> Result<(), ListingError> {
    let headers = answer.headers();
    let limited = headers.contains_key("retry-after")
        || headers
            .get("x-ratelimit-remaining")
            .is_some_and(|left| left == "0");
    match answer.status().as_u16() {
        200 => Ok(()),
        429 => Err(RateLimited),
        403 if limited => Err(RateLimited),
        status => Err(Status(status)),
    }
}

/// The releases on one page: at most `PER_PAGE`, or the page is refused.
struct Records(Vec<Record>);

impl<'de> Deserialize<'de> for Records {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PageVisitor;

        impl<'de> Visitor<'de> for PageVisitor {
            type Value = Records;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {PER_PAGE} releases")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Records, A::Error> {
                let mut records = Vec::new();
                while records.len() < PER_PAGE {
                    match seq.next_element()? {
                        Some(record) => records.push(record),
                        None => return Ok(Records(records)),
                    }
                }
                match seq.next_element::<IgnoredAny>()? {
                    Some(_) => Err(A::Error::invalid_length(PER_PAGE + 1, &self)),
                    None => Ok(Records(records)),
                }
            }
        }

        deserializer.deserialize_seq(PageVisitor)
    }
}

/// What is read of one release. The rest, its notes and files among it, is
/// skipped without being kept.
struct Record {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<Timestamp>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    TagName,
    Draft,
    Prerelease,
    PublishedAt,
    #[serde(other)]
    Other,
}

// Written out because a derived one also reads an array, by position.
impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RecordVisitor;

        impl<'de> Visitor<'de> for RecordVisitor {
            type Value = Record;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a release")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Record, A::Error> {
                let mut tag_name = None;
                let mut draft = None;
                let mut prerelease = None;
                // The outer `Option` is whether the field is there, the
                // inner one whether it is null.
                let mut published_at: Option<Option<Timestamp>> = None;
                while let Some(field) = map.next_key()? {
                    match field {
                        Field::TagName => once(&mut tag_name, "tag_name", &mut map)?,
                        Field::Draft => once(&mut draft, "draft", &mut map)?,
                        Field::Prerelease => once(&mut prerelease, "prerelease", &mut map)?,
                        Field::PublishedAt => once(&mut published_at, "published_at", &mut map)?,
                        Field::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                let missing = A::Error::missing_field;
                Ok(Record {
                    tag_name: tag_name.ok_or_else(|| missing("tag_name"))?,
                    draft: draft.ok_or_else(|| missing("draft"))?,
                    prerelease: prerelease.ok_or_else(|| missing("prerelease"))?,
                    published_at: published_at.flatten(),
                })
            }
        }

        deserializer.deserialize_map(RecordVisitor)
    }
}

/// Reads the value of the field `name` into `slot`, unless it already has one.
fn once<'de, T: Deserialize<'de>, A: MapAccess<'de>>(
    slot: &mut Option<T>,
    name: &'static str,
    map: &mut A,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(A::Error::duplicate_field(name));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

impl Record {
    fn publication(self) -> Result<Publication, ListingError> {
        let tag = self.tag_name;
        if tag.is_empty()
            || tag.len() > MAX_TAG_BYTES
            || tag.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Malformed);
        }
        Ok(Publication {
            tag,
            draft: self.draft,
            prerelease: self.prerelease,
            published_at: self.published_at,
        })
    }
}

pub(crate) fn parse_one(bytes: &[u8]) -> Result<Publication, ListingError> {
    serde_json::from_slice::<Record>(bytes)
        .map_err(|_| Malformed)?
        .publication()
}

/// The pages a `Link` header names.
#[derive(Debug, Default, PartialEq, Eq)]
struct Links {
    next: Option<u32>,
    last: Option<u32>,
    prev: Option<u32>,
    first: Option<u32>,
}

impl Links {
    /// Whether the pages named agree with each other and with `page`, asked
    /// when GitHub had said there are `promised` pages. A page past those may
    /// name the one before it as the last.
    fn agree(&self, page: u32, promised: u32) -> bool {
        self.next.is_none_or(|next| next == page + 1)
            && self.prev.is_none_or(|prev| prev == page - 1)
            && self.first.is_none_or(|first| first == 1)
            && self
                .last
                .is_none_or(|last| last >= self.next.unwrap_or(page.min(promised)))
    }
}

/// The links of the answer for `page`. Anything but the form GitHub uses is
/// refused: a `next` read as none would end the listing early.
fn links(headers: &HeaderMap, page: u32, promised: u32) -> Result<Links, ListingError> {
    let mut values = headers.get_all("link").iter();
    let Some(value) = values.next() else {
        return Ok(Links::default());
    };
    if values.next().is_some() {
        return Err(Pagination);
    }
    let links = value
        .to_str()
        .ok()
        .and_then(parse_links)
        .ok_or(Pagination)?;
    if !links.agree(page, promised) {
        return Err(Pagination);
    }
    Ok(links)
}

/// Reads `<address>; rel="name"` entries, separated by commas.
fn parse_links(value: &str) -> Option<Links> {
    let mut links = Links::default();
    let mut rest = Some(value);
    while let Some(entry) = rest {
        let (url, after) = entry.trim_start().strip_prefix('<')?.split_once('>')?;
        let (parameters, others) = match after.split_once(',') {
            Some((parameters, others)) => (parameters, Some(others)),
            None => (after, None),
        };
        rest = others;
        let slot = match parameters.trim().strip_prefix(';')?.trim_start() {
            r#"rel="next""# => &mut links.next,
            r#"rel="last""# => &mut links.last,
            r#"rel="prev""# => &mut links.prev,
            r#"rel="first""# => &mut links.first,
            _ => return None,
        };
        if slot.replace(linked_page(url)?).is_some() {
            return None;
        }
    }
    Some(links)
}

/// The page number in `url`, when it is this listing's address on GitHub's
/// API over HTTPS.
fn linked_page(url: &str) -> Option<u32> {
    let (path, query) = url.strip_prefix(ORIGIN)?.split_once('?')?;
    let by_number = path
        .strip_prefix("repositories/")
        .and_then(|path| path.strip_suffix("/releases"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()));
    if path != RELEASES && !by_number {
        return None;
    }
    let size = format!("per_page={PER_PAGE}");
    let (one, other) = query.split_once('&')?;
    let page = if one == size {
        other
    } else if other == size {
        one
    } else {
        return None;
    };
    let digits = page.strip_prefix("page=")?;
    let page: u32 = digits.parse().ok()?;
    // Also refuses `+2` and `02`.
    (page > 0 && page.to_string() == digits).then_some(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::coordinator::SelectedTrack;

    const NUMBERED: &str = "https://api.github.com/repositories/1234/releases";

    fn record(tag: &str, prerelease: bool) -> String {
        format!(
            r#"{{"id":1,"tag_name":"{tag}","draft":false,"prerelease":{prerelease},"published_at":"2026-12-01T10:00:00Z","assets":[{{"name":"a"}}]}}"#
        )
    }

    /// `count` Dev builds, the first numbered `from`.
    fn dev_builds(from: usize, count: usize) -> String {
        let records: Vec<_> = (from..from + count)
            .map(|number| record(&format!("dev-{number}"), true))
            .collect();
        format!("[{}]", records.join(","))
    }

    fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Answer {
        let mut answer = Response::builder().status(status);
        for (name, value) in headers {
            answer = answer.header(*name, *value);
        }
        answer.body(body.as_bytes().to_vec()).unwrap()
    }

    /// A page as GitHub sends it, with links to the pages given.
    fn page(body: &str, links: &[(&str, u32)]) -> Answer {
        if links.is_empty() {
            return answer(200, &[], body);
        }
        let link: Vec<_> = links
            .iter()
            .map(|(rel, page)| format!(r#"<{NUMBERED}?per_page=100&page={page}>; rel="{rel}""#))
            .collect();
        answer(200, &[("link", &link.join(", "))], body)
    }

    /// Lists from `answers`, and gives the addresses asked. Asking for more
    /// than there are fails the test.
    fn listed(answers: Vec<Answer>) -> (Result<Publications, ListingError>, Vec<String>) {
        let mut answers = answers.into_iter();
        let mut asked = Vec::new();
        let result = list_with(TOTAL_TIMEOUT, |url, timeout| {
            assert!(timeout <= REQUEST_TIMEOUT);
            asked.push(url.to_owned());
            Ok(answers.next().expect("one request too many"))
        });
        assert_eq!(
            answers.next().map(|_| ()),
            None,
            "an answer was not asked for"
        );
        (result, asked)
    }

    fn refused(answers: Vec<Answer>) -> ListingError {
        listed(answers).0.expect_err("the listing is refused")
    }

    #[test]
    fn every_page_is_listed() {
        let last = format!("[{},{}]", record("v0.7.0", false), record("dev-7", true));
        let (result, asked) = listed(vec![
            page(&dev_builds(200, 100), &[("next", 2), ("last", 3)]),
            page(
                &dev_builds(100, 100),
                &[("prev", 1), ("next", 3), ("last", 3), ("first", 1)],
            ),
            page(&last, &[("prev", 2), ("first", 1)]),
        ]);
        let publications = result.unwrap();
        assert_eq!(publications.iter().count(), 202);
        assert_eq!(
            publications.iter().find(|p| p.tag == "v0.7.0"),
            Some(&Publication {
                tag: "v0.7.0".to_owned(),
                draft: false,
                prerelease: false,
                published_at: Some("2026-12-01T10:00:00Z".parse().unwrap()),
            })
        );
        // Every request goes to the fixed address, not to the linked one.
        let base = "https://api.github.com/repos/victorbonnet/enclos/releases?per_page=100&page=";
        assert_eq!(asked, [1, 2, 3].map(|page| format!("{base}{page}")));
    }

    #[test]
    fn a_repository_without_releases_lists_none() {
        let publications = listed(vec![page("[]", &[])]).0.unwrap();
        assert_eq!(publications.iter().count(), 0);
    }

    #[test]
    fn a_full_page_without_a_next_one_is_confirmed() {
        let full = || page(&dev_builds(1, 100), &[]);
        let (result, asked) = listed(vec![full(), page("[]", &[])]);
        assert_eq!(result.unwrap().iter().count(), 100);
        assert_eq!(asked.len(), 2);

        assert_eq!(
            refused(vec![full(), page(&dev_builds(101, 1), &[])]),
            Incomplete
        );
        assert_eq!(
            refused(vec![full(), page("[]", &[("last", 2)])]),
            Incomplete
        );

        // The page past the end may name the real last page, and no other.
        let past = |last| page("[]", &[("prev", 1), ("last", last), ("first", 1)]);
        assert!(listed(vec![full(), past(1)]).0.is_ok());
        assert_eq!(refused(vec![full(), past(3)]), Incomplete);
    }

    #[test]
    fn a_page_with_more_than_was_asked_is_refused() {
        let over = || dev_builds(1, PER_PAGE + 1);
        assert_eq!(refused(vec![page(&over(), &[])]), Malformed);
        let more = page(&over(), &[("next", 2), ("last", 2)]);
        assert_eq!(refused(vec![more]), Malformed);
        // Whatever the one too many is.
        let null = over().replace(&record("dev-101", true), "null");
        assert_eq!(refused(vec![page(&null, &[])]), Malformed);
        // On a later page too.
        let first = page(&dev_builds(200, 100), &[("next", 2), ("last", 2)]);
        let last = page(&over(), &[("prev", 1), ("first", 1)]);
        assert_eq!(refused(vec![first, last]), Malformed);
    }

    #[test]
    fn a_short_page_with_a_next_one_is_refused() {
        for count in [1, PER_PAGE - 1] {
            let short = || dev_builds(1, count);
            assert_eq!(refused(vec![page(&short(), &[("next", 2)])]), Incomplete);
            let with_last = page(&short(), &[("next", 2), ("last", 2)]);
            assert_eq!(refused(vec![with_last]), Incomplete);
            // On a later page too.
            let first = page(&dev_builds(200, 100), &[("next", 2), ("last", 3)]);
            let middle = page(&short(), &[("prev", 1), ("next", 3), ("last", 3)]);
            assert_eq!(refused(vec![first, middle]), Incomplete);
        }
    }

    #[test]
    fn contradictory_links_are_refused() {
        let first = || page(&dev_builds(1, 100), &[("next", 2), ("last", 3)]);
        for links in [
            &[("prev", 7), ("first", 4), ("last", 1)][..],
            &[("prev", 7)],
            &[("prev", 2)],
            &[("prev", 3)],
            &[("prev", u32::MAX)],
            &[("first", 2)],
            &[("first", 4)],
            &[("last", 1)],
            &[("next", 3), ("last", 2)],
            &[("prev", 1), ("next", 2)],
            // One wrong link among right ones.
            &[("prev", 1), ("next", 3), ("last", 3), ("first", 2)],
            &[("prev", 2), ("next", 3), ("last", 3), ("first", 1)],
        ] {
            let second = page(&dev_builds(101, 100), links);
            assert_eq!(refused(vec![first(), second]), Pagination, "{links:?}");
        }
        // Nothing comes before page 1.
        for links in [&[("prev", 1)][..], &[("first", 2)]] {
            let sent = page(&dev_builds(1, 1), links);
            assert_eq!(refused(vec![sent]), Pagination, "{links:?}");
        }
        // The page asked past the end is held to the same.
        let full = page(&dev_builds(1, 100), &[]);
        let past = page("[]", &[("prev", 2), ("last", 1)]);
        assert_eq!(refused(vec![full, past]), Pagination);
    }

    #[test]
    fn the_only_page_may_name_itself_first_and_last() {
        let only = page(&dev_builds(1, 3), &[("first", 1), ("last", 1)]);
        assert_eq!(listed(vec![only]).0.unwrap().iter().count(), 3);
    }

    #[test]
    fn a_draft_and_a_missing_date_are_kept_as_facts() {
        let body = r#"[{"tag_name":"v1.0.0","draft":true,"prerelease":false,"published_at":null}]"#;
        let publications = listed(vec![page(body, &[])]).0.unwrap();
        let only = publications.iter().next().unwrap();
        assert!(only.draft);
        assert_eq!(only.published_at, None);

        let absent = body.replace(r#","published_at":null"#, "");
        assert_ne!(absent, body);
        assert_eq!(listed(vec![page(&absent, &[])]).0.unwrap(), publications);
    }

    #[test]
    fn what_is_not_read_of_a_release_is_ignored() {
        let plain = record("v1.0.0", false);
        let notes = r#"{"body":"\"tag_name\":\"v9\"","author":{"tag_name":"v8","draft":true},"assets":[[],{}],"body":1,"#;
        let full = plain.replacen('{', notes, 1);
        let read = |body: &str| listed(vec![page(&format!("[{body}]"), &[])]).0.unwrap();
        assert_eq!(read(&full), read(&plain));
    }

    /// What a caller could do with a listing today. It can tell which
    /// publications are not on its track, but has no rule to pick one.
    #[derive(Debug, PartialEq)]
    enum Discovery {
        Unavailable(Reason),
    }

    #[derive(Debug, PartialEq)]
    enum Reason {
        NoCompleteListing(ListingError),
        NoSelectionContract { on_track: Vec<String> },
    }

    fn discover(track: SelectedTrack, answers: Vec<Answer>) -> Discovery {
        let publications = match listed(answers).0 {
            Ok(publications) => publications,
            Err(error) => return Discovery::Unavailable(Reason::NoCompleteListing(error)),
        };
        let on_track = publications
            .iter()
            .filter(|p| !p.draft)
            .filter(|p| match track {
                SelectedTrack::Release => !p.prerelease && p.tag.starts_with('v'),
                SelectedTrack::Dev => p.prerelease && p.tag.starts_with("dev-"),
            })
            .map(|p| p.tag.clone())
            .collect();
        Discovery::Unavailable(Reason::NoSelectionContract { on_track })
    }

    #[test]
    fn a_consumer_filters_its_track_and_still_offers_nothing() {
        let answers = || {
            let mut first = vec![record("dev-12", true), record("v0.7.0", false)];
            // On neither track.
            first.extend((1..=98).map(|n| record(&format!("v0.8.0-rc.{n}"), true)));
            let first = format!("[{}]", first.join(","));
            vec![
                page(&first, &[("next", 2), ("last", 2)]),
                page(&dev_builds(11, 1), &[("prev", 1), ("first", 1)]),
            ]
        };
        for (track, expected) in [
            (SelectedTrack::Release, vec!["v0.7.0"]),
            (SelectedTrack::Dev, vec!["dev-12", "dev-11"]),
        ] {
            let on_track = expected.into_iter().map(str::to_owned).collect();
            assert_eq!(
                discover(track, answers()),
                Discovery::Unavailable(Reason::NoSelectionContract { on_track })
            );
        }

        // The first page alone has a release, but the listing is not whole.
        let mut cut = answers();
        cut[1] = page("[]", &[]);
        assert_eq!(
            discover(SelectedTrack::Release, cut),
            Discovery::Unavailable(Reason::NoCompleteListing(Incomplete))
        );
    }

    #[test]
    fn malformed_json_and_records_are_refused() {
        let good = record("dev-1", true);
        let long = record(&"v".repeat(MAX_TAG_BYTES + 1), false);
        for body in [
            "",
            "{}",
            "null",
            "[",
            "[null]",
            "[[\"v1.0.0\",false,false,null]]",
            "[] []",
            r#"[{"draft":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":false}]"#,
            r#"[{"tag_name":7,"draft":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":"no","prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"published_at":"soon"}]"#,
            r#"[{"tag_name":null,"draft":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","tag_name":"v2.0.0","draft":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":false,"draft":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"prerelease":false}]"#,
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"published_at":null,"published_at":null}]"#,
            // A field that is not read is still JSON.
            r#"[{"tag_name":"v1.0.0","draft":false,"prerelease":false,"body":}]"#,
            &format!("[{}]", record("", false)),
            &format!("[{}]", record("v1 0", false)),
            &format!("[{}]", record("v1\\n", false)),
            &format!("[{long}]"),
            // One bad record refuses the good one beside it.
            &format!("[{good},{{}}]"),
        ] {
            assert_eq!(refused(vec![page(body, &[])]), Malformed, "{body}");
        }

        // Text that is not UTF-8, in a field that is not read.
        let mut sent = page(&format!("[{good}]").replace(r#""a""#, r#""?""#), &[]);
        let at = sent.body().iter().position(|b| *b == b'?').unwrap();
        sent.body_mut()[at] = 0xff;
        assert_eq!(refused(vec![sent]), Malformed);
    }

    #[test]
    fn malformed_and_off_host_links_are_refused() {
        let query = "per_page=100&page=2";
        let own = format!("{ORIGIN}{RELEASES}?{query}");
        let next = |url: &str| format!(r#"<{url}>; rel="next""#);
        assert_eq!(
            parse_links(&next(&own)),
            Some(Links {
                next: Some(2),
                ..Links::default()
            })
        );
        for link in [
            // Another scheme, host, port, user or path.
            next(&own.replace("https:", "http:")),
            next(&own.replace("api.github.com", "example.com")),
            next(&own.replace("api.github.com", "api.github.com.example.com")),
            next(&own.replace("api.github.com", "api.github.com:8443")),
            next(&own.replace("api.github.com", "api.github.com@example.com")),
            next(&own.replace("victorbonnet/enclos", "someone/enclos")),
            next(&own.replace("/releases", "/tags")),
            next(&format!("/{RELEASES}?{query}")),
            next(&format!("{ORIGIN}repositories//releases?{query}")),
            next(&format!("{ORIGIN}repositories/1/2/releases?{query}")),
            // Another page than the next, or none that can be read.
            next(&own.replace("&page=2", "&page=1")),
            next(&own.replace("&page=2", "&page=3")),
            next(&own.replace("&page=2", "&page=02")),
            next(&own.replace("&page=2", "&page=2&page=3")),
            next(&own.replace("&page=2", "&page=99999999999")),
            next(&own.replace("&page=2", "")),
            next(&own.replace("per_page=100", "per_page=30")),
            next(&format!("{own}#x")),
            // Not the form of the header.
            String::new(),
            own.clone(),
            format!("<{own}"),
            format!("<{own}>"),
            format!("<{own}>; rel=next"),
            format!(r#"<{own}>; rel="next last""#),
            format!(r#"<{own}>; rel="following""#),
            format!("{},", next(&own)),
            format!("{0}, {0}", next(&own)),
            // `last` before `next`.
            format!(
                r#"{}, <{}>; rel="last""#,
                next(&own),
                own.replace("&page=2", "&page=1")
            ),
            // A link that is not followed is held to the same address.
            format!(r#"{}, <https://example.com/>; rel="last""#, next(&own)),
        ] {
            let sent = answer(200, &[("link", &link)], &dev_builds(1, 1));
            assert_eq!(refused(vec![sent]), Pagination, "{link}");
        }

        let twice = [("link", &*next(&own)), ("link", &*next(&own))];
        assert_eq!(refused(vec![answer(200, &twice, "[]")]), Pagination);
    }

    #[test]
    fn a_listing_that_ends_early_or_moves_is_refused() {
        let first = || page(&dev_builds(1, 100), &[("next", 2), ("last", 3)]);
        // Page 3 was promised.
        let short = page(&dev_builds(101, 5), &[("prev", 1), ("first", 1)]);
        assert_eq!(refused(vec![first(), short]), Incomplete);
        let last_only = page(&dev_builds(1, 5), &[("last", 2)]);
        assert_eq!(refused(vec![last_only]), Incomplete);
        // A page with nothing on it, though more follow.
        assert_eq!(refused(vec![page("[]", &[("next", 2)])]), Incomplete);
        // The last of page 1 again on page 2.
        let moved = page(&dev_builds(100, 5), &[("prev", 1), ("first", 1)]);
        let first = page(&dev_builds(1, 100), &[("next", 2), ("last", 2)]);
        assert_eq!(refused(vec![first, moved]), Incomplete);
    }

    #[test]
    fn a_decreasing_last_page_is_refused_before_requesting_the_next_page() {
        let first = |last| page(&dev_builds(1, 100), &[("next", 2), ("last", last)]);
        let second = || {
            page(
                &dev_builds(101, 100),
                &[("prev", 1), ("next", 3), ("last", 3)],
            )
        };

        // Both pages are full and distinct. The same links on page 2 lead
        // to a complete listing when page 1 also declares page 3 last.
        let (result, asked) = listed(vec![
            first(3),
            second(),
            page(&dev_builds(201, 1), &[("prev", 2)]),
        ]);
        assert_eq!(asked, [1, 2, 3].map(page_url));
        assert_eq!(result.unwrap().iter().nth(200).unwrap().tag, "dev-201");

        // Only the first declaration changes. Page 3 is still within both
        // bounds, and listed would fail if it were requested.
        let (result, asked) = listed(vec![first(4), second()]);
        assert_eq!(result, Err(Incomplete));
        assert_eq!(asked, [1, 2].map(page_url));
    }

    #[test]
    fn a_last_page_that_moves_is_refused() {
        // Whole but for page 2, which goes past the last page of page 1.
        for second in [
            &[("prev", 1), ("first", 1), ("next", 3), ("last", 3)][..],
            &[("prev", 1), ("first", 1), ("next", 3)],
        ] {
            let mut answers = vec![
                page(&dev_builds(102, 100), &[("next", 2), ("last", 2)]),
                page(&dev_builds(2, 100), second),
                page(&dev_builds(1, 1), &[("prev", 2), ("first", 1)]),
            ]
            .into_iter();
            let result = list_with(TOTAL_TIMEOUT, |_, _| Ok(answers.next().unwrap()));
            assert_eq!(result, Err(Incomplete), "{second:?}");
            // Refused at page 2: page 3 is not asked for.
            assert_eq!(answers.count(), 1, "{second:?}");
        }

        // Nor may it move back.
        let first = page(&dev_builds(101, 100), &[("next", 2), ("last", 3)]);
        let second = page(&dev_builds(1, 100), &[("prev", 1), ("last", 2)]);
        assert_eq!(refused(vec![first, second]), Incomplete);

        // The page asked past the end may name the same one again.
        let whole = listed(vec![
            page(&dev_builds(101, 100), &[("next", 2), ("last", 2)]),
            page(&dev_builds(1, 100), &[("prev", 1), ("first", 1)]),
            page("[]", &[("prev", 2), ("last", 2), ("first", 1)]),
        ]);
        assert_eq!(whole.0.unwrap().iter().count(), 200);
    }

    #[test]
    fn http_errors_and_rate_limits_are_refused() {
        let body = dev_builds(1, 1);
        for status in [201, 204, 206, 301, 302, 304, 401, 403, 404, 500, 503] {
            let sent = answer(status, &[("location", "https://example.com/")], &body);
            assert_eq!(refused(vec![sent]), Status(status));
        }
        for sent in [
            answer(429, &[], &body),
            answer(403, &[("x-ratelimit-remaining", "0")], &body),
            answer(403, &[("retry-after", "60")], &body),
        ] {
            assert_eq!(refused(vec![sent]), RateLimited);
        }
        let left = answer(403, &[("x-ratelimit-remaining", "59")], &body);
        assert_eq!(refused(vec![left]), Status(403));

        // On a later page too: what was read before it is not returned.
        let first = page(&dev_builds(1, 100), &[("next", 2), ("last", 2)]);
        assert_eq!(refused(vec![first, answer(429, &[], "")]), RateLimited);
    }

    #[test]
    fn a_failed_request_is_refused() {
        for error in [TimedOut, Unreachable("no route".to_owned())] {
            let result = list_with(TOTAL_TIMEOUT, |_, _| Err(error.clone()));
            assert_eq!(result, Err(error));
        }
    }

    #[test]
    fn the_time_for_the_whole_listing_is_bounded() {
        let none = list_with(Duration::ZERO, |_, _| panic!("asked without time left"));
        assert_eq!(none, Err(TimedOut));

        let total = Duration::from_millis(20);
        let late = list_with(total, |_, timeout| {
            assert!(timeout <= total);
            std::thread::sleep(total * 2);
            Ok(page("[]", &[]))
        });
        assert_eq!(late, Err(TimedOut));
    }

    #[test]
    fn pages_and_bytes_are_bounded() {
        // Refused at once when GitHub says there are too many pages.
        let many = page(&dev_builds(1, 100), &[("next", 2), ("last", MAX_PAGES + 1)]);
        assert_eq!(refused(vec![many]), TooMany);
        // And at the last page allowed when it does not.
        let endless = (1..=MAX_PAGES)
            .map(|n| page(&dev_builds(n as usize * 100, 100), &[("next", n + 1)]))
            .collect();
        assert_eq!(refused(endless), TooMany);

        let spaces = |count| format!("[]{}", " ".repeat(count - 2));
        assert!(listed(vec![page(&spaces(MAX_PAGE_BYTES), &[])]).0.is_ok());
        let over = page(&spaces(MAX_PAGE_BYTES + 1), &[]);
        assert_eq!(refused(vec![over]), TooLarge);
    }

    #[test]
    fn the_agent_stays_on_https_and_follows_no_redirect() {
        let agent = agent();
        assert!(agent.config().https_only());
        assert_eq!(agent.config().max_redirects(), 0);
        // Refused before any connection is made.
        assert!(matches!(
            agent.get("http://127.0.0.1:9/").call(),
            Err(ureq::Error::RequireHttpsOnly(_))
        ));
    }
}
