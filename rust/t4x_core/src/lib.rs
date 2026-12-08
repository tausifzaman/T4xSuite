#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod vpn_engine;

use aho_corasick::AhoCorasickBuilder;
use jni::objects::{JBooleanArray, JByteArray, JIntArray, JLongArray, JObject, JString};
use jni::sys::{jboolean, jbyteArray, jint, jintArray, jobjectArray};
use jni::JNIEnv;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::ptr;

const MAX_SPAN: usize = 2 * 1024 * 1024;
const MAX_JSON: usize = 64 * 1024 * 1024;

fn search(path: &str, query: &str, offsets: &[i64], lengths: &[i32]) -> Vec<i32> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    let file_size = metadata.len();
    let Ok(matcher) = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build([query.as_bytes()])
    else {
        return Vec::new();
    };
    let capacity = lengths
        .iter()
        .filter_map(|n| usize::try_from(*n).ok())
        .max()
        .unwrap_or(0)
        .min(MAX_SPAN);
    let mut scratch = vec![0; capacity];
    let mut found = Vec::with_capacity(offsets.len().min(lengths.len()));
    for (index, (&offset, &length)) in offsets.iter().zip(lengths).enumerate() {
        let (Ok(offset), Ok(length)) = (u64::try_from(offset), usize::try_from(length)) else {
            continue;
        };
        // Reject oversized spans rather than silently searching only a prefix.
        if length > MAX_SPAN || offset > file_size || length as u64 > file_size - offset {
            continue;
        }
        let Some(bytes) = scratch.get_mut(..length) else {
            continue;
        };
        let mut read = 0;
        while read < length {
            let Some(position) = offset.checked_add(read as u64) else {
                break;
            };
            let Some(tail) = bytes.get_mut(read..) else {
                break;
            };
            match file.read_at(tail, position) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if read == length && matcher.is_match(&*bytes) {
            if let Ok(index) = i32::try_from(index) {
                found.push(index);
            }
        }
    }
    found
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeSearchSpool(
    mut env: JNIEnv,
    _this: JObject,
    path: JString,
    query: JString,
    offsets: JLongArray,
    lengths: JIntArray,
) -> jintArray {
    let result = (|| -> jni::errors::Result<_> {
        let path: String = env.get_string(&path)?.into();
        let query: String = env.get_string(&query)?.into();
        let count = env
            .get_array_length(&offsets)?
            .min(env.get_array_length(&lengths)?);
        let mut starts = vec![0; count as usize];
        let mut sizes = vec![0; count as usize];
        env.get_long_array_region(&offsets, 0, &mut starts)?;
        env.get_int_array_region(&lengths, 0, &mut sizes)?;
        let matches = search(&path, &query, &starts, &sizes);
        let out = env.new_int_array(matches.len() as i32)?;
        env.set_int_array_region(&out, 0, &matches)?;
        Ok(out.into_raw())
    })();
    result.unwrap_or_else(|_| {
        let _ = env.exception_clear();
        env.new_int_array(0)
            .map(|a| a.into_raw())
            .unwrap_or(ptr::null_mut())
    })
}

const KEYS: [&str; 14] = [
    "name_value",
    "common_name",
    "dns_names",
    "dns_name",
    "subdomains",
    "domains",
    "domain",
    "subdomain",
    "host",
    "name",
    "sub",
    "fqdn",
    "hostname",
    "value",
];
struct Domains<'a> {
    base: &'a str,
    limit: usize,
    names: BTreeSet<String>,
    full: bool,
}
impl Domains<'_> {
    fn add(&mut self, value: &str) {
        for line in value.split(['\r', '\n']) {
            if self.full {
                break;
            }
            // The Kotlin tokenizer discards lines longer than 255 characters before trimming.
            if line.chars().take(256).count() > 255 {
                continue;
            }
            let name = line
                .trim()
                .strip_prefix("*.")
                .unwrap_or(line.trim())
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !(3..=253).contains(&name.len())
                || !name.contains('.')
                || name.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                continue;
            }
            if !self.base.is_empty()
                && name != self.base
                && !name
                    .strip_suffix(self.base)
                    .is_some_and(|p| p.ends_with('.'))
            {
                continue;
            }
            self.names.insert(name);
            self.full = self.names.len() >= self.limit;
        }
    }
}
struct DomainSeed<'a, 'b> {
    domains: &'a mut Domains<'b>,
    capture: bool,
    depth: usize,
}
impl<'de> DeserializeSeed<'de> for DomainSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.depth > 24 {
            return Err(serde::de::Error::custom("CRT JSON too deeply nested"));
        }
        deserializer.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for DomainSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("CRT JSON")
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<(), E> {
        if self.capture {
            self.domains.add(s);
        }
        if self.domains.full {
            Err(E::custom("CRT cap"))
        } else {
            Ok(())
        }
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(DomainSeed {
                domains: self.domains,
                capture: self.capture,
                depth: self.depth + 1,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key.chars().count() > 256 {
                return Err(serde::de::Error::custom("CRT key too long"));
            }
            map.next_value_seed(DomainSeed {
                domains: self.domains,
                capture: KEYS.contains(&key.as_str()),
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}
fn parse_domains(bytes: &[u8], base: &str, limit: usize) -> Option<(Vec<String>, bool)> {
    if limit == 0 || limit > 100_000 {
        return None;
    }
    let capped = bytes.len() > MAX_JSON;
    let bytes = bytes.get(..bytes.len().min(MAX_JSON))?;
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) if capped && error.error_len().is_none() => {
            std::str::from_utf8(bytes.get(..error.valid_up_to())?).ok()?
        }
        Err(_) => return None,
    };
    let mut domains = Domains {
        base,
        limit,
        names: BTreeSet::new(),
        full: false,
    };
    if text.trim_start().starts_with(['[', '{', '"']) {
        let mut decoder = serde_json::Deserializer::from_slice(text.as_bytes());
        loop {
            let seed = DomainSeed {
                domains: &mut domains,
                capture: true,
                depth: 0,
            };
            if let Err(error) = seed.deserialize(&mut decoder) {
                if domains.full || (capped && error.is_eof()) {
                    break;
                }
                // A bounded stream chunk can end inside a giant name_value string.
                // Complete only that token and accept it solely if the name cap
                // is reached; otherwise incomplete JSON remains a strict null.
                if error.is_eof() && !text.as_bytes().ends_with(b"\\") {
                    let mut prefix = text.as_bytes().to_vec();
                    // Invalidate the unfinished last line: only newline-delimited
                    // names already complete in the chunk can reach the cap.
                    prefix.extend_from_slice(b"#\"");
                    let mut retry = Domains {
                        base,
                        limit,
                        names: BTreeSet::new(),
                        full: false,
                    };
                    let _ = (DomainSeed {
                        domains: &mut retry,
                        capture: true,
                        depth: 0,
                    })
                    .deserialize(&mut serde_json::Deserializer::from_slice(&prefix));
                    if retry.full {
                        return Some((retry.names.into_iter().collect(), true));
                    }
                }
                return None;
            }
            let remaining = decoder.end();
            if remaining.is_ok() {
                break;
            }
            // end() does not consume trailing input: deserialize the next NDJSON value.
        }
    } else {
        domains.add(text);
    }
    Some((domains.names.into_iter().collect(), capped || domains.full))
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeParseCrtDomains(
    mut env: JNIEnv,
    _this: JObject,
    input: JByteArray,
    base: JString,
    limit: jint,
    truncated: JBooleanArray,
) -> jobjectArray {
    let result = (|| -> Option<_> {
        if env.get_array_length(&truncated).ok()? > 0 {
            env.set_boolean_array_region(&truncated, 0, &[0]).ok()?;
        }
        let length = usize::try_from(env.get_array_length(&input).ok()?).ok()?;
        // Copy at most the cap plus one marker byte from a potentially enormous Java array.
        let input = if length > MAX_JSON + 1 {
            let mut prefix = vec![0i8; MAX_JSON + 1];
            env.get_byte_array_region(&input, 0, &mut prefix).ok()?;
            prefix.into_iter().map(|c| c as u8).collect()
        } else {
            env.convert_byte_array(&input).ok()?
        };
        let base: String = env.get_string(&base).ok()?.into();
        let (names, full) = parse_domains(&input, &base, usize::try_from(limit).ok()?)?;
        if env.get_array_length(&truncated).ok()? > 0 {
            env.set_boolean_array_region(&truncated, 0, &[u8::from(full)])
                .ok()?;
        }
        let out = env
            .new_object_array(names.len() as i32, "java/lang/String", JObject::null())
            .ok()?;
        for (i, name) in names.iter().enumerate() {
            let value = env.new_string(name).ok()?;
            env.set_object_array_element(&out, i as i32, &value).ok()?;
            env.delete_local_ref(value).ok()?;
        }
        Some(out.into_raw())
    })();
    result.unwrap_or(ptr::null_mut())
}

#[cfg(test)]
mod tests;

fn replace(
    input: &[u8],
    pattern: &str,
    replacement: &str,
    ignore_case: bool,
    is_regex: bool,
    limit: usize,
) -> Option<Vec<u8>> {
    // Java replacement escapes and Unicode text remain with the Kotlin implementation.
    if !pattern.is_ascii()
        || replacement.chars().any(|c| u32::from(c) > 255)
        || (is_regex
            && (replacement.contains(['$', '\\'])
                || pattern.contains("(?")
                || ["++", "*+", "?+", "}+", "[[:"]
                    .iter()
                    .any(|part| pattern.contains(part))
                || pattern.contains("\\b")
                || pattern.contains("\\B")
                || pattern.contains("\\v")
                || (pattern.contains('$')
                    && input
                        .last()
                        .is_some_and(|c| matches!(c, b'\n' | b'\r' | 0x85)))))
    {
        return None;
    }
    let replacement: Vec<u8> = replacement.chars().map(|c| c as u8).collect();
    let effective = if is_regex {
        pattern.to_owned()
    } else {
        regex::escape(pattern)
    };
    // Java's dot excludes CR and NEL as well as LF; Rust's byte dot excludes LF.
    if is_regex && pattern.contains('.') && input.iter().any(|c| *c == b'\r' || *c == 0x85) {
        return None;
    }
    let re = regex::bytes::RegexBuilder::new(&effective)
        .unicode(false)
        .case_insensitive(ignore_case)
        .size_limit(1 << 20)
        .build()
        .ok()?;
    // Rust suppresses an empty match adjacent to a nonempty match; Java emits
    // both (e.g. a* on aaa). Keep nullable regexes with Java's replacement loop.
    if is_regex && re.is_match(b"") {
        return None;
    }
    // Preflight before replace_all allocates: retain the existing per-match budget rollback.
    let mut size = 0usize;
    let mut end = 0;
    for m in re.find_iter(input) {
        size = size
            .checked_add(m.start().checked_sub(end)?)?
            .checked_add(replacement.len())?;
        if size > limit {
            return None;
        }
        end = m.end();
    }
    size = size.checked_add(input.len().checked_sub(end)?)?;
    if size > limit {
        return None;
    }
    Some(
        re.replace_all(input, regex::bytes::NoExpand(&replacement))
            .into_owned(),
    )
}

#[no_mangle]
pub extern "system" fn Java_dev_t4xsuite_core_NativeCore_nativeMatchReplaceAll(
    mut env: JNIEnv,
    _this: JObject,
    input: JByteArray,
    pattern: JString,
    replacement: JString,
    ignore_case: jboolean,
    is_regex: jboolean,
    limit: jint,
) -> jbyteArray {
    let result = (|| -> Option<_> {
        let input = env.convert_byte_array(&input).ok()?;
        let pattern: String = env.get_string(&pattern).ok()?.into();
        let replacement: String = env.get_string(&replacement).ok()?.into();
        let out = replace(
            &input,
            &pattern,
            &replacement,
            ignore_case != 0,
            is_regex != 0,
            usize::try_from(limit).ok()?,
        )?;
        Some(env.byte_array_from_slice(&out).ok()?.into_raw())
    })();
    result.unwrap_or(ptr::null_mut())
}
