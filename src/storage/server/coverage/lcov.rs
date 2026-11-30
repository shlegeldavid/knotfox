use super::{
    BranchId, DUPLICATE, ENCODING, MAX_FILES, MAX_RECORDS, MAX_TOKEN, MeasuredFile, PARSE_LIMIT,
    line_number, number, source_path,
};
use crate::{Error, Result};
use std::{collections::BTreeMap, time::Instant};

const SYNTAX: Error = Error("coverage_lcov_syntax");

#[derive(Default)]
struct File<'a> {
    version: Option<&'a str>,
    lines: BTreeMap<u32, Line<'a>>,
    branches: BTreeMap<(u32, u32, BranchId), Branch>,
}

struct Line<'a> {
    hits: u64,
    checksum: Option<&'a str>,
    end: Option<u32>,
}

#[derive(Eq, PartialEq)]
struct Branch {
    location: u32,
    marker: Option<u8>,
    excluded: bool,
    taken: Option<u64>,
}

pub(super) fn parse(raw: &[u8], deadline: Instant) -> Result<Vec<MeasuredFile>> {
    let text = std::str::from_utf8(raw).map_err(|_| ENCODING)?;
    let mut files = BTreeMap::<&str, File<'_>>::new();
    let mut current = None;
    let mut records = 0;
    for row in text.split_terminator('\n') {
        let row = row.strip_suffix('\r').unwrap_or(row);
        if row.len() > MAX_TOKEN || Instant::now() >= deadline {
            return Err(PARSE_LIMIT);
        }
        if row.chars().any(char::is_control) {
            return Err(ENCODING);
        }
        if row.is_empty() {
            continue;
        }
        if row == "end_of_record" {
            current.take().ok_or(SYNTAX)?;
            continue;
        }
        let (key, value) = row.split_once(':').ok_or(SYNTAX)?;
        if key == "TN" && current.is_none() {
            continue;
        }
        if key == "SF" && current.is_none() {
            source_path(value)?;
            if files.len() == MAX_FILES && !files.contains_key(value) {
                return Err(PARSE_LIMIT);
            }
            current = Some(value);
            files.entry(value).or_default();
            continue;
        }
        let path = current.ok_or(SYNTAX)?;
        records += 1;
        if records > MAX_RECORDS {
            return Err(PARSE_LIMIT);
        }
        let file = files.get_mut(path).ok_or(SYNTAX)?;
        match key {
            "DA" => parse_line(file, value)?,
            "BRDA" => parse_branch(file, value)?,
            "VER" if !value.is_empty() => merge_optional(&mut file.version, Some(value))?,
            "LF" | "LH" | "BRF" | "BRH" | "FNF" | "FNH" | "FNCF" | "FNCH" | "MCF" | "MCH" => {
                number::<u64>(value)?;
            }
            "FN" | "FNDA" | "FNL" | "FNA" => auxiliary(key, value)?,
            _ => return Err(SYNTAX),
        }
    }
    if current.is_some() || files.is_empty() {
        return Err(SYNTAX);
    }
    Ok(files
        .into_iter()
        .map(|(path, file)| {
            let mut output = MeasuredFile::new(path.to_owned());
            output.lines = file.lines.into_iter().map(|(line, data)| (line, data.hits > 0)).collect();
            output.branches = file
                .branches
                .into_iter()
                .filter(|(_, branch)| !branch.excluded)
                .map(|((line, block, id), branch)| (line, block, id, branch.taken.unwrap_or(0) > 0))
                .collect();
            output
        })
        .collect())
}

fn parse_line<'a>(file: &mut File<'a>, value: &'a str) -> Result<()> {
    let mut fields = value.split(',');
    let line = line_number(fields.next().ok_or(SYNTAX)?)?;
    let hits = number(fields.next().ok_or(SYNTAX)?)?;
    let checksum = fields.next().filter(|value| !value.is_empty());
    let end = fields.next().map(line_number).transpose()?;
    if fields.next().is_some()
        || end.is_some_and(|end| end <= line || end - line > 127)
    {
        return Err(SYNTAX);
    }
    let previous = file.lines.entry(line).or_insert(Line { hits, checksum, end });
    if previous.hits != hits {
        return Err(DUPLICATE);
    }
    merge_optional(&mut previous.checksum, checksum)?;
    merge_optional(&mut previous.end, end)
}

fn parse_branch(file: &mut File<'_>, value: &str) -> Result<()> {
    let mut fields = value.splitn(3, ',');
    let line = line_number(fields.next().ok_or(SYNTAX)?)?;
    let block_field = fields.next().ok_or(SYNTAX)?;
    let (block, location) = match block_field.split_once('^') {
        Some((block, location)) => (block, line_number(location)?),
        None => (block_field, line),
    };
    if line.abs_diff(location) > 127 {
        return Err(SYNTAX);
    }
    let marker = block.bytes().next().filter(|marker| matches!(marker, b'e' | b'f'));
    let block = if marker.is_some() { &block[1..] } else { block };
    let excluded = block.starts_with('U');
    let block = number(block.strip_prefix('U').unwrap_or(block))?;
    let (branch, taken) = fields.next().and_then(|value| value.rsplit_once(',')).ok_or(SYNTAX)?;
    if branch.is_empty() {
        return Err(SYNTAX);
    }
    let branch = if branch.bytes().all(|byte| byte.is_ascii_digit()) {
        BranchId::Index(number(branch)?)
    } else {
        BranchId::Expression(branch.to_owned())
    };
    let taken = (taken != "-").then(|| number(taken)).transpose()?;
    let measurement = Branch { location, marker, excluded, taken };
    match file.branches.entry((line, block, branch)) {
        std::collections::btree_map::Entry::Vacant(entry) => {
            entry.insert(measurement);
        }
        std::collections::btree_map::Entry::Occupied(entry) if entry.get() != &measurement => {
            return Err(DUPLICATE);
        }
        _ => {}
    }
    Ok(())
}

fn merge_optional<T: Eq>(previous: &mut Option<T>, value: Option<T>) -> Result<()> {
    if let Some(value) = value {
        if previous.as_ref().is_some_and(|previous| previous != &value) {
            return Err(DUPLICATE);
        }
        *previous = Some(value);
    }
    Ok(())
}

fn auxiliary(key: &str, value: &str) -> Result<()> {
    let (head, remainder) = value.split_once(',').ok_or(SYNTAX)?;
    if remainder.is_empty() {
        return Err(SYNTAX);
    }
    match key {
        "FN" => {
            let line = line_number(head)?;
            if let Some((end, name)) = remainder.split_once(',')
                && !end.is_empty() && end.bytes().all(|byte| byte.is_ascii_digit())
                && (line_number(end)? < line || name.is_empty())
            {
                return Err(SYNTAX);
            }
        }
        "FNDA" => {
            number::<u64>(head)?;
        }
        "FNL" => {
            number::<u32>(head.strip_suffix('c').unwrap_or(head))?;
            let (line, end) = remainder.split_once(',').unwrap_or((remainder, remainder));
            if line_number(end)? < line_number(line)? {
                return Err(SYNTAX);
            }
        }
        "FNA" => {
            let index_len = head.bytes().take_while(u8::is_ascii_digit).count();
            let (count, name) = remainder.split_once(',').ok_or(SYNTAX)?;
            number::<u32>(&head[..index_len])?;
            number::<u64>(count)?;
            if name.is_empty() || !head[index_len..].bytes().all(|byte| b"exd0123456789".contains(&byte)) {
                return Err(SYNTAX);
            }
        }
        _ => return Err(SYNTAX),
    }
    Ok(())
}
