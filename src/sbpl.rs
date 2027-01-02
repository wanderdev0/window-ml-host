//! sbpl.rs — writes paths and names into a Seatbelt profile's strings: literals, and regexes that match in any case.
//!
//! Seatbelt reads at most [`MAX`] bytes in one string, counted after its escapes are undone (measured on macOS 27), and a
//! letter that matches in either case takes four. A path past that is held by several regexes that must all match
//! ([`at`]). A string that cannot be made to fit is written as it is: `sandbox-exec` refuses the whole profile and the
//! call does not start, so no rule is ever left out or shortened.

use std::path::Path;

/// The most bytes Seatbelt reads in one string of a profile, its escapes undone.
pub const MAX: usize = 1023;

/// A regex fragment matching `s` literally and case-insensitively (macOS filesystems are case-insensitive, and
/// Seatbelt's regexes are not).
pub fn ci(s: &str) -> String {
    let mut out = String::new();
    s.chars().for_each(|c| ci_char(c, &mut out));
    out
}

/// One character of [`ci`].
pub fn ci_char(c: char, out: &mut String) {
    if c.is_ascii_alphabetic() {
        out.extend(['[', c.to_ascii_lowercase(), c.to_ascii_uppercase(), ']']);
    } else {
        if is_special(c) {
            out.push('\\');
        }
        out.push(c);
    }
}

/// Whether a regex reads `c` as more than itself.
fn is_special(c: char) -> bool {
    "\\.^$|()[]{}*+?".contains(c)
}

/// An SBPL string literal.
pub fn lit(p: &Path) -> String {
    let mut out = String::from("\"");
    for c in p.to_string_lossy().chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// An SBPL regex filter, `(regex "…")`, its pattern as an escaped string literal.
pub fn re(r: &str) -> String {
    format!("(regex {})", lit(Path::new(r)))
}

/// The filter for paths that are `head` in any case, then `tail` (a regex fragment, `$` or `(/|$)` at its end where the
/// match must stop): `^head` `tail` as one regex where that fits, else several (`pieces`).
pub fn at(head: &str, tail: &str) -> String {
    held_at(head, tail).unwrap_or_else(|| re(&format!("^{}{tail}", ci(head))))
}

/// [`at`], or `None` when no way of writing it fits.
fn held_at(head: &str, tail: &str) -> Option<String> {
    let all: Vec<String> = pieces(head, tail, MAX)?.iter().map(|r| re(r)).collect();
    Some(if all.len() == 1 { all.concat() } else { format!("(require-all {})", all.join(" ")) })
}

/// [`at`] for a directory's names: `dir`, a `/`, one of `names`, then `tail`. One filter a name where the names together
/// do not fit after so long a `dir`.
pub fn names_in(dir: &Path, names: &[&str], tail: &str) -> String {
    let dir = dir.to_string_lossy();
    let any = format!("/({}){tail}", names.iter().map(|n| ci(n)).collect::<Vec<_>>().join("|"));
    held_at(&dir, &any).unwrap_or_else(|| {
        let each: Vec<String> = names.iter().map(|n| at(&format!("{dir}/{n}"), tail)).collect();
        format!("(require-any {})", each.join(" "))
    })
}

/// Regexes of at most `max` bytes that together match what `^head` `tail` does: that one where it fits. Each starts at
/// the path's start with something for what comes before its own part ([`skip`]), and writes its own part as [`ci`] does;
/// the parts follow each other, so every character of `head` is in exactly one, and the last regex carries `tail`. `None`
/// when a part cannot fit even one character, or the last one cannot fit `tail`.
fn pieces(head: &str, tail: &str, max: usize) -> Option<Vec<String>> {
    let (mut out, mut from) = (Vec::new(), 0);
    loop {
        let mut one = format!("^{}", skip(&head[..from]));
        let mut to = from;
        for c in head[from..].chars() {
            let mut next = String::new();
            ci_char(c, &mut next);
            if one.len() + next.len() > max {
                break;
            }
            one.push_str(&next);
            to += c.len_utf8();
        }
        if to == head.len() && one.len() + tail.len() <= max {
            one.push_str(tail);
            out.push(one);
            return Some(out);
        }
        // Where all of `head` is written and `tail` did not fit beside it, `tail` goes in a regex of its own.
        if to == from {
            return None;
        }
        out.push(one);
        from = to;
    }
}

/// A regex for a path's start that the regexes before this one check: a whole segment as one of any name, and the one
/// `before` ends in, or one that is shorter as itself, character for character. A path that has the checked start has
/// its own part at the same place, for no name holds a `/`.
fn skip(before: &str) -> String {
    let (whole, part) = before.rsplit_once('/').map_or((None, before), |(w, p)| (Some(w), p));
    let mut out = String::new();
    for s in whole.into_iter().flat_map(|w| w.split('/')) {
        if s.len() > ANY_NAME.len() {
            out.push_str(ANY_NAME)
        } else {
            out.extend(s.chars().map(stand_in))
        }
        out.push('/');
    }
    out.extend(part.chars().map(stand_in));
    out
}

/// One segment of any name. It loads faster than a [`stand_in`] a character: 0.3 s against 2.2 s for 256 paths of 320
/// letters (measured).
const ANY_NAME: &str = "[^/]+";

/// `c`, or `.` where that would take more than its own bytes. `.` is one byte and never a part of a longer character
/// (measured).
fn stand_in(c: char) -> char {
    if c.is_ascii_alphabetic() || is_special(c) { '.' } else { c }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Characters a regex reads as more than themselves, a quote, a space, a newline, and ones of two, three and four
    /// bytes, among letters: the length of each head below is chosen, and which character a cut meets varies with it.
    const MIX: &str = "aB.c*D e(f)+é/g[h]\"i日J\\k|l{m}😀n^o$p?q\nr_1-/";

    fn head(chars: usize) -> String {
        std::iter::once('/').chain(MIX.chars().cycle()).take(chars).collect()
    }

    // --- one regex where it fits, several where it does not ---

    #[test]
    fn a_path_that_fits_is_one_regex_and_one_past_it_is_parts_that_all_fit() {
        // guards: the bytes counted are the regex's own, not those of the literal that escapes it.
        let fits = format!("/{}", "a".repeat((MAX - 3) / 4));
        assert_eq!(at(&fits, "$"), re(&format!("^{}$", ci(&fits))));
        let quotes = "\"".repeat(MAX - 2);
        assert!(at(&quotes, "$").starts_with("(regex "), "a quote is one byte once unescaped");
        let past = format!("{fits}aa");
        let two = at(&past, "$");
        assert!(two.starts_with("(require-all (regex ") && two.matches("(regex ").count() == 2, "{two}");
    }

    #[test]
    fn every_character_is_checked_by_one_part_and_skipped_by_the_later_ones() {
        // Over every length, so a cut meets each kind of character; at a small bound too, where there are many parts.
        for (max, longest) in [(60, 70), (200, 230), (MAX, 900)] {
            for n in 1..longest {
                let h = head(n);
                let Some(parts) = pieces(&h, "(/|$)", max) else {
                    assert!(h.len() + "^(/|$)".len() + 4 > max, "{n} characters could have been written in {max}");
                    continue;
                };
                let last = parts.len() - 1;
                let mut own = String::new();
                for (i, p) in parts.iter().enumerate() {
                    assert!(p.len() <= max, "part {i} of {n} has {} bytes", p.len());
                    let mine = p.strip_prefix(&format!("^{}", skip(&own))).expect("the start, skipped");
                    let mine = if i == last { mine.strip_suffix("(/|$)").expect("the tail is last") } else { mine };
                    // What this part checks is a run of whole characters: the next of `h`, as `ci` writes them.
                    let from = own.len();
                    while own.len() < h.len() && ci(&h[from..own.len()]).len() < mine.len() {
                        own.push(h[own.len()..].chars().next().unwrap());
                    }
                    assert_eq!(ci(&h[from..own.len()]), mine, "part {i} of {n}");
                }
                assert_eq!(own, h, "every character, once and in order");
            }
        }
    }

    #[test]
    fn a_path_that_cannot_be_made_to_fit_is_written_whole_for_the_profile_to_be_refused() {
        // guards: no rule is dropped or shortened; the string past the bound is what stops the call.
        let long = format!("/{}", "a".repeat(MAX));
        assert_eq!(at(&long, "$"), re(&format!("^{}$", ci(&long))));
        // Names that skipping makes no shorter: up to what `^`, `$` and a last letter need, the longest path has 1023.
        let short = |n: usize| "/a".repeat(512)[..n].to_string();
        assert!(at(&short(1018), "$").starts_with("(require-all "));
        assert!(at(&short(1020), "$").starts_with("(regex "));
        // With one longer name in it, a path of the longest length fits.
        assert!(at(&format!("/{}{}", "a".repeat(100), short(922)), "$").starts_with("(require-all "));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_path_that_cannot_be_made_to_fit_stops_the_call_before_it_runs() {
        let short = |n: usize| "/a".repeat(512)[..n].to_string();
        for (n, code, said) in [(1018, 0, "ran\n"), (1020, 65, "")] {
            let profile = format!("(version 1)(allow default)(deny file-write* {})", at(&short(n), "$"));
            let out = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/bin/echo", "ran"])
                .output()
                .unwrap();
            assert_eq!((out.status.code(), String::from_utf8(out.stdout).unwrap().as_str()), (Some(code), said), "{n}");
        }
    }

    #[test]
    fn a_directorys_names_are_one_regex_where_it_fits_and_one_filter_a_name_past_it() {
        let names = ["hooks", "config"];
        let dir = Path::new("/w/p");
        assert_eq!(
            names_in(dir, &names, "(/|$)"),
            re(&format!("^{}/({}|{})(/|$)", ci("/w/p"), ci("hooks"), ci("config")))
        );
        let long = format!("/{}", "a".repeat(300));
        let any = format!("/({}|{})(/|$)", ci("hooks"), ci("config"));
        assert_eq!(names_in(Path::new(&long), &names, "(/|$)"), at(&long, &any), "together, after the long part");
        let long = format!("/{}", "a".repeat(990));
        let each = names.map(|n| at(&format!("{long}/{n}"), "(/|$)")).join(" ");
        assert_eq!(each.matches("(require-all ").count(), 2, "each name fits by itself");
        assert_eq!(names_in(Path::new(&long), &names, "(/|$)"), format!("(require-any {each})"));
    }

    // --- both forms against Seatbelt itself ---

    /// Which of `paths`, all below `top`, a call under a profile that holds `filter`'s names may not change. Each is a
    /// directory and one process tries them all, but for two that differ in case alone: those are one directory here.
    #[cfg(target_os = "macos")]
    fn held<'a>(filter: &str, top: &Path, paths: &'a std::collections::BTreeSet<String>) -> Vec<(&'a str, bool)> {
        use std::collections::HashMap;
        let prefixes = |p: &'a str| p.match_indices('/').map(|(i, _)| i).chain([p.len()]).map(move |i| &p[..i]);
        let mut turns: Vec<(HashMap<String, &str>, Vec<&str>)> = vec![];
        for p in paths {
            let fits = |spelled: &HashMap<String, &str>| {
                prefixes(p).all(|x| spelled.get(&x.to_lowercase()).is_none_or(|as_| *as_ == x))
            };
            let n = turns.iter().position(|(spelled, _)| fits(spelled)).unwrap_or(turns.len());
            if n == turns.len() {
                turns.push(Default::default());
            }
            turns[n].0.extend(prefixes(p).map(|x| (x.to_lowercase(), x)));
            turns[n].1.push(p);
        }
        let profile = format!("(version 1)(allow default)(deny file-write* {filter})");
        let tries = r#"for (@ARGV) { print chmod(0755, $_) ? "may\n" : $!{EPERM} ? "held\n" : "$!\n" }"#;
        let mut out = vec![];
        for (_, turn) in turns {
            let made: Vec<_> = turn.iter().map(|p| top.join(p)).collect();
            made.iter().for_each(|p| std::fs::create_dir_all(p).unwrap());
            let args = ["-p", &profile, "/usr/bin/perl", "-MErrno", "-e", tries];
            let o = std::process::Command::new("/usr/bin/sandbox-exec").args(args).args(&made).output().unwrap();
            let said = String::from_utf8(o.stdout).unwrap();
            let said: Vec<&str> = said.lines().collect();
            assert!(said.len() == turn.len() && said.iter().all(|s| ["may", "held"].contains(s)), "{said:?}");
            out.extend(turn.into_iter().zip(said.iter().map(|s| *s == "held")));
            std::fs::remove_dir_all(top).unwrap();
        }
        out
    }

    /// Paths near `rel`: itself, each of its prefixes, a segment more, two neighbours swapped, one repeated, one left
    /// out, two joined, the case flipped, and one character changed on each side of every place in `cuts`.
    #[cfg(target_os = "macos")]
    fn near<'a>(rel: &'a str, cuts: &[usize]) -> std::collections::BTreeSet<String> {
        let segs: Vec<&'a str> = rel.split('/').collect();
        let flip = |c: char| if c.is_ascii_uppercase() { c.to_ascii_lowercase() } else { c.to_ascii_uppercase() };
        let mut out = std::collections::BTreeSet::from([rel.to_string(), rel.chars().map(flip).collect()]);
        out.extend([format!("{rel}/x"), format!("{rel}x"), format!("x/{rel}"), format!("x{rel}")]);
        for i in 0..segs.len() {
            let with = |f: &dyn Fn(&mut Vec<&'a str>)| {
                let mut s = segs.clone();
                f(&mut s);
                s.join("/")
            };
            out.insert(with(&|s| s.truncate(i + 1)));
            out.insert(with(&|s| s.insert(i, segs[i])));
            out.insert(with(&|s| {
                s.remove(i);
            }));
            if i > 0 {
                out.insert(with(&|s| s.swap(i - 1, i)));
                out.insert(format!("{}{}", segs[..i].join("/"), segs[i..].join("/")));
            }
        }
        let chars: Vec<char> = rel.chars().collect();
        for i in cuts.iter().flat_map(|&c| [c.wrapping_sub(1), c]).filter(|&i| i < chars.len() && chars[i] != '/') {
            let mut c = chars.clone();
            c[i] = if c[i] == '#' { '%' } else { '#' };
            out.insert(c.into_iter().collect());
        }
        out.retain(|p| !p.is_empty() && !p.starts_with('/'));
        out
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn several_regexes_hold_what_the_one_does_for_every_path_near_the_held_one() {
        // guards: a path that has every part of the held one, but in another order or at another depth, is not held.
        // pin: `.` stands for no non-ASCII character in a Seatbelt regex.
        let d = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(d.path()).unwrap();
        let rels = [
            "abcdefgh/ijklmnop/qrstuvwx/yzabcdef",
            "one/two/one/two/one/two/one/two",
            "a.b+c/(d)[e]/{f}|g/h^i$j/k*l?m/n\\o",
            "with space/a \"quote\"/line\nbreak/tab\tend",
            "é/üü/日本/語.é/😀/a😀b/éclair",
            "d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t",
        ];
        let tails = ["$", "(/|$)", "/", "/[^/]+$"];
        let all: Vec<(&str, &str)> = rels.iter().flat_map(|&r| tails.map(|t| [(r, t); 2])).flatten().collect();
        let run = |n: usize, rel: &str, tail: &str| {
            let top = base.join(n.to_string());
            let whole = format!("{}/{rel}", top.display());
            // The least bound that fits, and one a little above: many parts, cut at different places along `rel`.
            let least = (1..MAX).find(|&m| pieces(&whole, tail, m).is_some()).unwrap();
            let parts = pieces(&whole, tail, least + 9 * (n % 2)).unwrap();
            let several = format!("(require-all {})", parts.iter().map(|p| re(p)).collect::<Vec<_>>().join(" "));
            let one = re(&format!("^{}{tail}", ci(&whole)));
            // Where each part begins, in characters of `rel`.
            let before = top.display().to_string().chars().count() + 1;
            let ends = whole.char_indices().map(|(i, _)| i);
            let starts = ends.enumerate().filter(|&(_, i)| {
                let (at, next) = (format!("^{}", skip(&whole[..i])), whole[i..].chars().next().unwrap());
                parts.iter().any(|p| p.strip_prefix(&at).is_some_and(|own| own.starts_with(&ci(&next.to_string()))))
            });
            let cuts: Vec<usize> = starts.filter_map(|(n, _)| n.checked_sub(before)).collect();
            assert!(!cuts.is_empty(), "{parts:?}");
            let mut seen = [0, 0];
            let near = near(rel, &cuts);
            for (form, filter) in [("one", &one), ("several", &several)] {
                let tried = held(filter, &top, &near);
                assert_eq!(tried.len(), near.len());
                for (p, held) in tried {
                    let (low, want) = (p.to_ascii_lowercase(), rel.to_ascii_lowercase());
                    let want = match tail {
                        "$" => low == want,
                        "(/|$)" => low == want || low.starts_with(&format!("{want}/")),
                        _ => low.starts_with(&format!("{want}/")),
                    };
                    assert_eq!(held, want, "{form}, {tail}: {p:?} near {rel:?}");
                    seen[usize::from(want)] += 1;
                }
            }
            assert!(seen[0] > 5 && seen[1] > 0, "{seen:?}");
        };
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    loop {
                        let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((rel, tail)) = all.get(n) else { return };
                        run(n, rel, tail);
                    }
                });
            }
        });
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_path_of_hundreds_of_letters_is_held_by_the_profile_and_its_neighbours_are_not() {
        let d = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(d.path()).unwrap();
        // Segments near the most a name can have, cut inside; with the base, near the most a path can have.
        for (n, longest) in [(150, 2), (240, 3), (30, 25)] {
            let segs: Vec<String> =
                (0..longest).map(|i| "abcdefghij".chars().cycle().skip(i).take(n).collect()).collect();
            let p = base.join(segs.join("/"));
            let f = at(&p.to_string_lossy(), "(/|$)");
            assert!(f.starts_with("(require-all "), "{} letters", p.as_os_str().len());
            let mut last = segs.clone();
            last[longest - 1].replace_range(n - 1.., "#");
            let mut turned = segs.clone();
            turned.reverse();
            let own = segs.join("/");
            let tried = [own.clone(), last.join("/"), turned.join("/"), segs[1..].join("/")].into();
            let held = held(&f, &base, &tried);
            assert_eq!(held.iter().filter(|(_, h)| *h).map(|(p, _)| *p).collect::<Vec<_>>(), [own], "{n}");
            assert_eq!(held.len(), 4, "{n}");
        }
    }
}
