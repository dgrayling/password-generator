//! Secure password generation that guarantees standard complexity criteria:
//! a minimum length plus at least one uppercase letter, lowercase letter,
//! digit and (optionally) symbol.
//!
//! Three modes:
//! - **phrase**: random dictionary words with randomly capitalized letters and
//!   digits/symbols between them ([`generate_phrase`]).
//! - **random**: uniformly random characters ([`generate`]).
//! - **plain**: letters and digits only, starting with a letter, for
//!   validators that choke on symbols ([`Options::plain`]).
//!
//! Every mode rejects passwords containing obvious sequences
//! ([`has_obvious_sequence`]).

use rand::Rng;
use rand::seq::{IndexedRandom, SliceRandom};
use std::fmt;

pub const MIN_LENGTH: usize = 12;
pub const DEFAULT_LENGTH: usize = 16;
/// Plain mode exists for restrictive sites, some of which cap length low.
pub const PLAIN_MIN_LENGTH: usize = 8;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";
const AMBIGUOUS: &str = "0Oo1lI|";

/// Runs of this many characters along any of [`SEQUENCE_ROWS`] (forwards or
/// backwards), or this many repeats of one character, count as obvious.
pub const SEQUENCE_LEN: usize = 3;
const SEQUENCE_ROWS: &[&str] = &[
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
];

/// True if `pw` contains an obvious sequence such as `abc`, `321`, `qwe`,
/// `lkj` or `aaa` (case-insensitive).
pub fn has_obvious_sequence(pw: &str) -> bool {
    let chars: Vec<char> = pw.chars().map(|c| c.to_ascii_lowercase()).collect();
    chars.windows(SEQUENCE_LEN).any(|w| {
        let repeated = w.iter().all(|&c| c == w[0]);
        let forward: String = w.iter().collect();
        let backward: String = w.iter().rev().collect();
        repeated
            || SEQUENCE_ROWS
                .iter()
                .any(|row| row.contains(&forward) || row.contains(&backward))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub length: usize,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    /// Require the first character to be a letter.
    pub letter_first: bool,
    pub min_length: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: DEFAULT_LENGTH,
            symbols: true,
            exclude_ambiguous: false,
            letter_first: false,
            min_length: MIN_LENGTH,
        }
    }
}

impl Options {
    /// Conservative settings for badly written validators: letters and digits
    /// only, no ambiguous characters, starting with a letter.
    pub fn plain(length: usize) -> Self {
        Self {
            length,
            symbols: false,
            exclude_ambiguous: true,
            letter_first: true,
            min_length: PLAIN_MIN_LENGTH,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooShort { min: usize, got: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooShort { min, got } => {
                write!(f, "password length must be at least {min} (got {got})")
            }
        }
    }
}

impl std::error::Error for Error {}

/// The character classes enabled by `opts`, each guaranteed non-empty.
fn classes(opts: &Options) -> Vec<Vec<char>> {
    let mut sets = vec![UPPER, LOWER, DIGITS];
    if opts.symbols {
        sets.push(SYMBOLS);
    }
    sets.into_iter()
        .map(|set| {
            set.chars()
                .filter(|c| !(opts.exclude_ambiguous && AMBIGUOUS.contains(*c)))
                .collect()
        })
        .collect()
}

/// Generate a password using the thread-local CSPRNG.
pub fn generate(opts: &Options) -> Result<String, Error> {
    generate_with(&mut rand::rng(), opts)
}

/// Generate a password using the supplied RNG (must be cryptographically secure
/// for real use).
pub fn generate_with<R: Rng + ?Sized>(rng: &mut R, opts: &Options) -> Result<String, Error> {
    let classes = classes(opts);
    let min = opts.min_length.max(classes.len());
    if opts.length < min {
        return Err(Error::TooShort {
            min,
            got: opts.length,
        });
    }

    let all: Vec<char> = classes.iter().flatten().copied().collect();
    // Regenerate until acceptable; rejecting whole candidates keeps the
    // result uniform over all acceptable passwords.
    loop {
        let pw = candidate(rng, opts, &classes, &all);
        let letter_ok = !opts.letter_first || pw.starts_with(|c: char| c.is_ascii_alphabetic());
        if letter_ok && !has_obvious_sequence(&pw) {
            return Ok(pw);
        }
    }
}

fn candidate<R: Rng + ?Sized>(
    rng: &mut R,
    opts: &Options,
    classes: &[Vec<char>],
    all: &[char],
) -> String {
    let mut chars: Vec<char> = Vec::with_capacity(opts.length);

    // One from each required class...
    for class in classes {
        chars.push(*class.choose(rng).expect("class is non-empty"));
    }
    // ...then fill the rest from the full pool...
    while chars.len() < opts.length {
        chars.push(*all.choose(rng).expect("pool is non-empty"));
    }
    // ...and shuffle so the required characters aren't at predictable positions.
    chars.shuffle(rng);

    chars.into_iter().collect()
}

/// Words from the EFF large wordlist (CC BY 3.0 US, Electronic Frontier
/// Foundation, https://www.eff.org/dice), with the four hyphenated entries removed.
const WORDLIST: &str = include_str!("eff_large_wordlist.txt");

pub const MIN_WORDS: usize = 4;
pub const MAX_WORDS: usize = 10;
/// Probability that any given letter in a phrase is capitalized.
const CAPITALIZE_PROBABILITY: f64 = 0.25;
/// When the word count is chosen automatically under a length limit, only use
/// 5 words if the limit leaves room for about this many letters per word;
/// otherwise squeezing in a 5th word forces every word to be very short.
const COMFORTABLE_WORD_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhraseOptions {
    /// Exact number of words; `None` picks 4 or 5 at random.
    pub words: Option<usize>,
    /// Maximum total length in characters, including separators.
    pub max_length: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhraseError {
    WordCount {
        min: usize,
        max: usize,
        got: usize,
    },
    MaxLengthTooShort {
        words: usize,
        min: usize,
        got: usize,
    },
}

impl fmt::Display for PhraseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhraseError::WordCount { min, max, got } => {
                write!(f, "word count must be between {min} and {max} (got {got})")
            }
            PhraseError::MaxLengthTooShort { words, min, got } => write!(
                f,
                "max length {got} is too short for {words} words (need at least {min})"
            ),
        }
    }
}

impl std::error::Error for PhraseError {}

fn wordlist() -> Vec<&'static str> {
    WORDLIST.lines().collect()
}

/// Generate a passphrase using the thread-local CSPRNG.
pub fn generate_phrase(opts: &PhraseOptions) -> Result<String, PhraseError> {
    generate_phrase_with(&mut rand::rng(), opts)
}

/// Generate a passphrase using the supplied RNG, e.g. `maRble7tuLip#Orbit=3vapor`
/// (separators are a single digit or symbol). Phrases containing obvious
/// sequences (e.g. "def" in "define") are regenerated.
pub fn generate_phrase_with<R: Rng + ?Sized>(
    rng: &mut R,
    opts: &PhraseOptions,
) -> Result<String, PhraseError> {
    loop {
        let pw = phrase_candidate(rng, opts)?;
        if !has_obvious_sequence(&pw) {
            return Ok(pw);
        }
    }
}

fn phrase_candidate<R: Rng + ?Sized>(
    rng: &mut R,
    opts: &PhraseOptions,
) -> Result<String, PhraseError> {
    let list = wordlist();
    let shortest = list
        .iter()
        .map(|w| w.len())
        .min()
        .expect("wordlist is non-empty");

    let count = opts.words.unwrap_or_else(|| {
        let five_fits = opts
            .max_length
            .is_none_or(|max| max >= 5 * COMFORTABLE_WORD_LEN + 4);
        if five_fits {
            rng.random_range(4..=5)
        } else {
            4
        }
    });
    if !(MIN_WORDS..=MAX_WORDS).contains(&count) {
        return Err(PhraseError::WordCount {
            min: MIN_WORDS,
            max: MAX_WORDS,
            got: count,
        });
    }

    // Letters available once the separators are accounted for.
    let mut budget = match opts.max_length {
        Some(max) => {
            let min = count * shortest + (count - 1);
            if max < min {
                return Err(PhraseError::MaxLengthTooShort {
                    words: count,
                    min,
                    got: max,
                });
            }
            max - (count - 1)
        }
        None => usize::MAX,
    };

    // Pick each word uniformly from those short enough to leave room for the
    // remaining words, then shuffle so shorter words aren't biased to the end.
    let mut chosen: Vec<&str> = Vec::with_capacity(count);
    for i in 0..count {
        let limit = budget - (count - i - 1) * shortest;
        let word = loop {
            let w = *list.choose(rng).expect("wordlist is non-empty");
            if w.len() <= limit {
                break w;
            }
        };
        budget -= word.len();
        chosen.push(word);
    }
    chosen.shuffle(rng);

    let mut words: Vec<Vec<char>> = chosen
        .into_iter()
        .map(|word| {
            word.chars()
                .map(|c| {
                    if rng.random_bool(CAPITALIZE_PROBABILITY) {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect()
        })
        .collect();

    // Guarantee at least one uppercase and one lowercase letter.
    let letters = |words: &Vec<Vec<char>>| words.iter().flatten().copied().collect::<Vec<_>>();
    if !letters(&words).iter().any(char::is_ascii_uppercase) {
        flip_random_letter(rng, &mut words, char::to_ascii_uppercase);
    }
    if !letters(&words).iter().any(char::is_ascii_lowercase) {
        flip_random_letter(rng, &mut words, char::to_ascii_lowercase);
    }

    // One separator per gap: one guaranteed digit, one guaranteed symbol, and
    // the rest drawn from digits + symbols. Count >= 4 means >= 3 gaps.
    let digits: Vec<char> = DIGITS.chars().collect();
    let symbols: Vec<char> = SYMBOLS.chars().collect();
    let pool: Vec<char> = digits.iter().chain(&symbols).copied().collect();
    let mut seps: Vec<char> = vec![
        *digits.choose(rng).expect("non-empty"),
        *symbols.choose(rng).expect("non-empty"),
    ];
    while seps.len() < count - 1 {
        seps.push(*pool.choose(rng).expect("non-empty"));
    }
    seps.shuffle(rng);

    let mut out = String::new();
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            out.push(seps[i - 1]);
        }
        out.extend(word);
    }
    Ok(out)
}

fn flip_random_letter<R: Rng + ?Sized>(rng: &mut R, words: &mut [Vec<char>], f: fn(&char) -> char) {
    let total: usize = words.iter().map(Vec::len).sum();
    let mut idx = rng.random_range(0..total);
    for word in words.iter_mut() {
        if idx < word.len() {
            word[idx] = f(&word[idx]);
            return;
        }
        idx -= word.len();
    }
}

/// Check that `pw` satisfies the criteria implied by `opts`.
pub fn meets_criteria(pw: &str, opts: &Options) -> bool {
    pw.chars().count() >= opts.min_length
        && !has_obvious_sequence(pw)
        && pw.chars().any(|c| c.is_ascii_uppercase())
        && pw.chars().any(|c| c.is_ascii_lowercase())
        && pw.chars().any(|c| c.is_ascii_digit())
        && (!opts.symbols || pw.chars().any(|c| SYMBOLS.contains(c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_meets_criteria() {
        for length in [MIN_LENGTH, DEFAULT_LENGTH, 64] {
            let opts = Options {
                length,
                ..Default::default()
            };
            for _ in 0..1000 {
                let pw = generate(&opts).unwrap();
                assert_eq!(pw.chars().count(), length);
                assert!(meets_criteria(&pw, &opts), "failed: {pw}");
            }
        }
    }

    #[test]
    fn rejects_short_length() {
        let opts = Options {
            length: 8,
            ..Default::default()
        };
        assert_eq!(
            generate(&opts),
            Err(Error::TooShort {
                min: MIN_LENGTH,
                got: 8
            })
        );
    }

    #[test]
    fn no_symbols() {
        let opts = Options {
            symbols: false,
            ..Default::default()
        };
        for _ in 0..1000 {
            let pw = generate(&opts).unwrap();
            assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()), "{pw}");
            assert!(meets_criteria(&pw, &opts));
        }
    }

    #[test]
    fn excludes_ambiguous() {
        let opts = Options {
            exclude_ambiguous: true,
            ..Default::default()
        };
        for _ in 0..1000 {
            let pw = generate(&opts).unwrap();
            assert!(!pw.chars().any(|c| AMBIGUOUS.contains(c)), "{pw}");
            assert!(meets_criteria(&pw, &opts));
        }
    }

    #[test]
    fn wordlist_is_clean() {
        let list = wordlist();
        assert_eq!(list.len(), 7772);
        assert!(
            list.iter()
                .all(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()))
        );
    }

    #[test]
    fn phrase_meets_criteria() {
        let opts = Options::default();
        for _ in 0..1000 {
            let pw = generate_phrase(&PhraseOptions::default()).unwrap();
            assert!(meets_criteria(&pw, &opts), "failed: {pw}");
            let words = pw.split(|c: char| !c.is_ascii_alphabetic()).count();
            assert!((4..=5).contains(&words), "{pw}");
        }
    }

    #[test]
    fn phrase_exact_word_count() {
        for n in MIN_WORDS..=MAX_WORDS {
            let pw = generate_phrase(&PhraseOptions {
                words: Some(n),
                max_length: None,
            })
            .unwrap();
            assert_eq!(
                pw.split(|c: char| !c.is_ascii_alphabetic()).count(),
                n,
                "{pw}"
            );
        }
    }

    #[test]
    fn phrase_rejects_bad_word_count() {
        for n in [0, 3, 11] {
            assert!(
                generate_phrase(&PhraseOptions {
                    words: Some(n),
                    max_length: None
                })
                .is_err()
            );
        }
    }

    #[test]
    fn phrase_respects_max_length() {
        let opts = Options::default();
        for max in 15..=40 {
            for words in [None, Some(4)] {
                for _ in 0..100 {
                    let pw = generate_phrase(&PhraseOptions {
                        words,
                        max_length: Some(max),
                    })
                    .unwrap();
                    assert!(pw.chars().count() <= max, "{pw} > {max}");
                    assert!(meets_criteria(&pw, &opts), "failed: {pw}");
                }
            }
        }
    }

    #[test]
    fn phrase_rejects_impossible_max_length() {
        // Shortest words are 3 letters: 4 words need 4*3 + 3 separators = 15.
        let err = generate_phrase(&PhraseOptions {
            words: None,
            max_length: Some(14),
        });
        assert_eq!(
            err,
            Err(PhraseError::MaxLengthTooShort {
                words: 4,
                min: 15,
                got: 14
            })
        );
        assert!(
            generate_phrase(&PhraseOptions {
                words: Some(5),
                max_length: Some(18),
            })
            .is_err()
        );
    }

    #[test]
    fn detects_obvious_sequences() {
        for bad in [
            "xxabcxx", "x321x", "QWErty", "xLKJx", "zxc", "aaa", "x999x", "x890x", "mnb", "deFine",
            "first", "answer",
        ] {
            assert!(has_obvious_sequence(bad), "should reject {bad}");
        }
        for ok in ["aZ9kQ2", "acegik", "13579", "qaz", "horse", "ab12", "aab"] {
            assert!(!has_obvious_sequence(ok), "should accept {ok}");
        }
    }

    #[test]
    fn plain_mode() {
        for length in [PLAIN_MIN_LENGTH, DEFAULT_LENGTH] {
            let opts = Options::plain(length);
            for _ in 0..1000 {
                let pw = generate(&opts).unwrap();
                assert_eq!(pw.len(), length);
                assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()), "{pw}");
                assert!(!pw.chars().any(|c| AMBIGUOUS.contains(c)), "{pw}");
                assert!(pw.starts_with(|c: char| c.is_ascii_alphabetic()), "{pw}");
                assert!(meets_criteria(&pw, &opts), "failed: {pw}");
            }
        }
        assert!(generate(&Options::plain(PLAIN_MIN_LENGTH - 1)).is_err());
    }

    #[test]
    fn passwords_differ() {
        let opts = Options::default();
        assert_ne!(generate(&opts).unwrap(), generate(&opts).unwrap());
    }
}
