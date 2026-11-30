use super::{
    Counts, DUPLICATE, ENCODING, MAX_FILES, MAX_PATH_BYTES, MAX_RECORDS, MAX_TOKEN, MeasuredFile,
    NUMBER, NormalizedCoverage, PARSE_LIMIT, line_number, number, source_path,
};
use crate::{Error, Result};
use quick_xml::{
    Reader, XmlVersion,
    escape::resolve_xml_entity,
    events::{BytesStart, Event},
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    time::Instant,
};

const SYNTAX: Error = Error("coverage_xml_syntax");
const EXTERNAL: Error = Error("coverage_xml_external");
const MAX_DEPTH: usize = 32;
const MAX_ATTRIBUTES: usize = 64;
// Exact prologue emitted by the pinned Istanbul Reports fixture.
const DOCTYPE: &str = r#"<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Element {
    Coverage,
    Sources,
    Source,
    Packages,
    Package,
    Classes,
    Class,
    ClassLines,
    Line,
    Conditions,
    Condition,
    Other,
}

type Conditions = BTreeMap<u32, (String, Option<bool>)>;

enum Branches {
    Absent,
    Measured(Counts, Option<Conditions>),
    Incomplete,
}

impl Branches {
    fn merge(&mut self, new: Self) {
        match (&mut *self, new) {
            (Self::Absent, Self::Absent) => {}
            (Self::Measured(counts, conditions), Self::Measured(new_counts, new_conditions))
                if *counts == new_counts
                    && (conditions.is_none() || new_conditions.is_none() || *conditions == new_conditions) =>
            {
                if conditions.is_none() {
                    *conditions = new_conditions;
                }
            }
            _ => *self = Self::Incomplete,
        }
    }
}

struct Line {
    number: u32,
    hits: u64,
    branch: Option<bool>,
    aggregate: Option<Counts>,
    conditions: Conditions,
    condition_conflict: bool,
}

impl Line {
    fn finish(self) -> Result<(u32, u64, Branches)> {
        let branches = if self.branch == Some(false) {
            if self.aggregate.is_none() && self.conditions.is_empty() {
                Branches::Absent
            } else {
                Branches::Incomplete
            }
        } else if let Some(aggregate) = self.aggregate {
            Branches::Measured(aggregate, None)
        } else if !self.conditions.is_empty() || self.branch == Some(true) {
            let mut counts = Counts::default();
            if self.conditions.is_empty()
                || self.condition_conflict
                || self.conditions.values().any(|(_, coverage)| coverage.is_none())
            {
                Branches::Incomplete
            } else {
                for (_, covered) in self.conditions.values() {
                    counts.add(u64::from(*covered == Some(true)), 1)?;
                }
                Branches::Measured(counts, Some(self.conditions))
            }
        } else {
            Branches::Absent
        };
        Ok((self.number, self.hits, branches))
    }
}

#[derive(Default)]
struct Report {
    stack: Vec<Element>,
    root_seen: bool,
    doctype_seen: bool,
    roots: BTreeSet<String>,
    source: String,
    files: BTreeMap<String, BTreeMap<u32, (u64, Branches)>>,
    class_path: Option<String>,
    line: Option<Line>,
    records: usize,
}

pub(super) fn parse(raw: &[u8], deadline: Instant, digest: String) -> Result<NormalizedCoverage> {
    let xml = std::str::from_utf8(raw).map_err(|_| ENCODING)?;
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if !xml_chars(xml) {
        return Err(ENCODING);
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    let mut report = Report::default();
    loop {
        let offset = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(|_| SYNTAX)?;
        let token = &xml.as_bytes()[offset..reader.buffer_position() as usize];
        if token.len() > MAX_TOKEN || Instant::now() >= deadline {
            return Err(PARSE_LIMIT);
        }
        match event {
            Event::Start(tag) => report.start(&tag)?,
            Event::Empty(tag) => {
                report.start(&tag)?;
                report.end()?;
            }
            Event::End(_) => report.end()?,
            Event::Text(text) if !text.contains("]]>") => report.text(&text)?,
            Event::CData(text) if report.stack.last() == Some(&Element::Source) => report.text(&text)?,
            Event::GeneralRef(reference) if report.stack.last() == Some(&Element::Source) => {
                if let Some(character) = reference.resolve_char_ref().map_err(|_| EXTERNAL)? {
                    report.text(character.encode_utf8(&mut [0; 4]))?;
                } else {
                    report.text(resolve_xml_entity(&reference).ok_or(EXTERNAL)?)?;
                }
            }
            Event::Decl(decl) if offset == 0 => declaration(&decl)?,
            Event::DocType(_)
                if !report.root_seen && !report.doctype_seen && token == DOCTYPE.as_bytes() =>
            {
                report.doctype_seen = true;
            }
            Event::Comment(_) => {}
            Event::PI(_) | Event::DocType(_) | Event::GeneralRef(_) => return Err(EXTERNAL),
            Event::Eof if report.root_seen && report.stack.is_empty() => break,
            _ => return Err(SYNTAX),
        }
    }
    let mut normalized = NormalizedCoverage::new(
        digest,
        "cobertura",
        report.files.into_iter().map(|(path, lines)| {
            let mut file = MeasuredFile::new(path);
            for (number, (hits, branches)) in lines {
                file.lines.push((number, hits != 0));
                match branches {
                    Branches::Measured(counts, _) => file.branch_aggregates.push((number, counts)),
                    Branches::Incomplete => file.unmeasured_branches.push(number),
                    Branches::Absent => {}
                }
            }
            file
        }).collect(),
    )?;
    normalized.source_roots = report.roots.into_iter().collect();
    Ok(normalized)
}

impl Report {
    fn start(&mut self, tag: &BytesStart<'_>) -> Result<()> {
        if self.stack.len() == MAX_DEPTH {
            return Err(PARSE_LIMIT);
        }
        let name = tag.name();
        let name = name.into_inner();
        if name.contains(':') {
            return Err(EXTERNAL);
        }
        if !valid_name(name) {
            return Err(SYNTAX);
        }
        let attrs = attributes(tag)?;
        let get = |name: &str| attrs.iter().find(|(key, _)| *key == name).map(|(_, v)| v.as_ref());
        let element = match (self.stack.last(), name) {
            (None, "coverage") if !self.root_seen => {
                self.root_seen = true;
                Element::Coverage
            }
            (None, _) | (_, "coverage") => return Err(SYNTAX),
            (Some(Element::Coverage), "sources") => Element::Sources,
            (Some(Element::Sources), "source") => Element::Source,
            (Some(Element::Coverage), "packages") => Element::Packages,
            (Some(Element::Packages), "package") => Element::Package,
            (Some(Element::Package), "classes") => Element::Classes,
            (Some(Element::Classes), "class") => {
                let path = get("filename").ok_or(SYNTAX)?;
                source_path(path)?;
                if self.files.len() == MAX_FILES && !self.files.contains_key(path) {
                    return Err(PARSE_LIMIT);
                }
                let path = path.to_owned();
                self.files.entry(path.clone()).or_default();
                self.class_path = Some(path);
                Element::Class
            }
            (Some(Element::Class), "lines") => Element::ClassLines,
            (Some(Element::ClassLines), "line") => {
                self.count_record()?;
                let branch = match get("branch") {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    None => None,
                    _ => return Err(SYNTAX),
                };
                self.line = Some(Line {
                    number: line_number(get("number").ok_or(SYNTAX)?)?,
                    hits: number(get("hits").ok_or(SYNTAX)?)?,
                    branch,
                    aggregate: get("condition-coverage").map(aggregate).transpose()?.flatten(),
                    conditions: BTreeMap::new(),
                    condition_conflict: false,
                });
                Element::Line
            }
            (Some(Element::Line), "conditions") => Element::Conditions,
            (Some(Element::Conditions), "condition") => {
                self.count_record()?;
                let number = number(get("number").ok_or(SYNTAX)?)?;
                let kind = get("type").filter(|value| !value.is_empty()).ok_or(SYNTAX)?;
                let covered = percentage(get("coverage").ok_or(SYNTAX)?)?;
                let line = self.line.as_mut().ok_or(SYNTAX)?;
                let previous = line.conditions.entry(number).or_insert_with(|| (kind.to_owned(), covered));
                line.condition_conflict |= previous.0 != kind || previous.1 != covered;
                Element::Condition
            }
            (Some(Element::Source | Element::Line | Element::Conditions | Element::Condition), _) => {
                return Err(SYNTAX);
            }
            _ => Element::Other,
        };
        self.stack.push(element);
        Ok(())
    }

    fn end(&mut self) -> Result<()> {
        match self.stack.pop().ok_or(SYNTAX)? {
            Element::Source if !self.source.is_empty() => {
                source_path(&self.source)?;
                if self.roots.len() == MAX_FILES && !self.roots.contains(&self.source) {
                    return Err(PARSE_LIMIT);
                }
                self.roots.insert(std::mem::take(&mut self.source));
            }
            Element::Class => self.class_path = None,
            Element::Line => {
                let (number, hits, branches) = self.line.take().ok_or(SYNTAX)?.finish()?;
                let path = self.class_path.as_deref().ok_or(SYNTAX)?;
                match self.files.get_mut(path).ok_or(SYNTAX)?.entry(number) {
                    Entry::Vacant(entry) => {
                        entry.insert((hits, branches));
                    }
                    Entry::Occupied(mut entry) => {
                        let (old_hits, old_branches) = entry.get_mut();
                        if *old_hits != hits {
                            return Err(DUPLICATE);
                        }
                        old_branches.merge(branches);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<()> {
        if self.stack.last() == Some(&Element::Source) {
            if self.source.len() + text.len() > MAX_PATH_BYTES {
                return Err(PARSE_LIMIT);
            }
            if !xml_chars(text) {
                return Err(ENCODING);
            }
            self.source.push_str(text);
        } else if !text.bytes().all(xml_space) {
            return Err(SYNTAX);
        }
        Ok(())
    }

    fn count_record(&mut self) -> Result<()> {
        self.records += 1;
        if self.records > MAX_RECORDS {
            return Err(PARSE_LIMIT);
        }
        Ok(())
    }
}

fn attributes<'a>(tag: &'a BytesStart<'_>) -> Result<Vec<(&'a str, Cow<'a, str>)>> {
    let mut result = Vec::new();
    for (index, attr) in tag.attributes().enumerate() {
        if index >= MAX_ATTRIBUTES {
            return Err(PARSE_LIMIT);
        }
        let attr = attr.map_err(|_| SYNTAX)?;
        let name = attr.key.into_inner();
        if name.contains(':') || matches!(name, "xmlns" | "schemaLocation" | "noNamespaceSchemaLocation") {
            return Err(EXTERNAL);
        }
        let name_offset = (name.as_ptr() as usize)
            .checked_sub(tag.as_ptr() as usize)
            .ok_or(SYNTAX)?;
        if !valid_name(name)
            || name_offset == 0
            || !xml_space(tag.as_bytes()[name_offset - 1])
            || attr.value.contains('<')
        {
            return Err(SYNTAX);
        }
        let value = attr
            .normalized_value_with(XmlVersion::Implicit1_0, 1, resolve_xml_entity)
            .map_err(|_| EXTERNAL)?;
        if !xml_chars(&value) {
            return Err(ENCODING);
        }
        result.push((name, value));
    }
    Ok(result)
}

fn declaration(decl: &str) -> Result<()> {
    let tag = BytesStart::from_content(decl, 3);
    let attrs = attributes(&tag)?;
    let mut attrs = attrs.iter().map(|(key, value)| (*key, value.as_ref())).peekable();
    if attrs.next() != Some(("version", "1.0")) || decl.contains('&') {
        return Err(SYNTAX);
    }
    if attrs.peek().is_some_and(|(key, _)| *key == "encoding") {
        let (_, encoding) = attrs.next().ok_or(SYNTAX)?;
        if !encoding.eq_ignore_ascii_case("UTF-8") {
            return Err(ENCODING);
        }
    }
    match (attrs.next(), attrs.next()) {
        (None | Some(("standalone", "yes" | "no")), None) => Ok(()),
        _ => Err(SYNTAX),
    }
}

fn aggregate(value: &str) -> Result<Option<Counts>> {
    let Some((percent, fraction)) = value.split_once('(') else {
        percentage(value)?;
        return Ok(None);
    };
    percentage(percent.trim_end_matches(' '))?;
    let (covered, total) = fraction.strip_suffix(')').and_then(|value| value.split_once('/')).ok_or(SYNTAX)?;
    let mut result = Counts::default();
    result.add(number(covered)?, number(total)?)?;
    Ok(Some(result))
}

fn percentage(value: &str) -> Result<Option<bool>> {
    let value = value.strip_suffix('%').ok_or(SYNTAX)?;
    let (whole, fractional) = match value.split_once('.') {
        Some((whole, fraction)) if !fraction.is_empty() && fraction.bytes().all(|b| b.is_ascii_digit()) => {
            (whole, fraction.bytes().any(|b| b != b'0'))
        }
        Some(_) => return Err(NUMBER),
        None => (value, false),
    };
    let whole = number::<u32>(whole)?;
    if whole > 100 || whole == 100 && fractional {
        return Err(NUMBER);
    }
    Ok(match (whole, fractional) {
        (0, false) => Some(false),
        (100, false) => Some(true),
        _ => None,
    })
}

fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn xml_chars(text: &str) -> bool {
    text.chars().all(|character| {
        (!character.is_control() || matches!(character, '\t' | '\n' | '\r'))
            && !matches!(character, '\u{fffe}' | '\u{ffff}')
    })
}

fn xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}
