//! Functions to deserialize crate types from DOF.

// Copyright 2021 Oxide Computer Company
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::mem::size_of;
use std::path::Path;

use goblin::Object;
use zerocopy::FromBytes;

use crate::dof::DOF_MAGIC;
use crate::dof_bindings::*;
use crate::{Error, Ident, Probe, Provider, Section};

fn string_at(bytes: &[u8], offset: usize) -> Result<&str, Error> {
    std::ffi::CStr::from_bytes_until_nul(bytes.get(offset..).ok_or(Error::ParseError)?)
        .map_err(|_| Error::ParseError)?
        .to_str()
        .map_err(|_| Error::ParseError)
}

fn section_bytes<'a>(buf: &'a [u8], header: &dof_sec) -> Result<&'a [u8], Error> {
    let start = usize::try_from(header.dofs_offset).map_err(|_| Error::ParseError)?;
    let size = usize::try_from(header.dofs_size).map_err(|_| Error::ParseError)?;
    buf.get(start..)
        .and_then(|tail| tail.get(..size))
        .ok_or(Error::ParseError)
}

fn offsets(buf: &[u8], first: u32, count: u16) -> Result<Vec<u32>, Error> {
    let (words, rest) = buf.as_chunks::<4>();
    if !rest.is_empty() {
        return Err(Error::ParseError);
    }
    Ok(words
        .get(first as usize..)
        .and_then(|tail| tail.get(..usize::from(count)))
        .ok_or(Error::ParseError)?
        .iter()
        .copied()
        .map(u32::from_ne_bytes)
        .collect())
}

fn provider_rows(
    buf: &[u8],
    mut visit: impl FnMut(&str, &mut dyn Iterator<Item = Result<Probe, Error>>) -> Result<(), Error>,
) -> Result<Ident, Error> {
    let (header, sections) = deserialize_raw_headers(buf)?;
    let ident = Ident::try_from(&header.dofh_ident[..])?;
    let get =
        |index: u32| section_bytes(buf, sections.get(index as usize).ok_or(Error::ParseError)?);
    for section in sections.iter().filter(|s| s.dofs_type == DOF_SECT_PROVIDER) {
        let provider = dof_provider::read_from_bytes(section_bytes(buf, section)?)
            .map_err(|_| Error::ParseError)?;
        let strings = get(provider.dofpv_strtab)?;
        let name = string_at(strings, provider.dofpv_name as usize)?;
        let fire = get(provider.dofpv_proffs)?;
        let enabled = get(provider.dofpv_prenoffs)?;
        let probes = get(provider.dofpv_probes)?;
        let mut chunks = probes.chunks_exact(size_of::<dof_probe>());
        if !chunks.remainder().is_empty() {
            return Err(Error::ParseError);
        }
        visit(
            name,
            &mut chunks.by_ref().map(|chunk| {
                let p = dof_probe::read_from_bytes(chunk).map_err(|_| Error::ParseError)?;
                let mut arg = p.dofpr_nargv as usize;
                let mut arguments = Vec::with_capacity(usize::from(p.dofpr_nargc));
                for _ in 0..p.dofpr_nargc {
                    let ty = string_at(strings, arg)?;
                    arg += ty.len() + 1;
                    arguments.push(ty.to_owned());
                }
                Ok(Probe {
                    name: string_at(strings, p.dofpr_name as usize)?.to_owned(),
                    function: string_at(strings, p.dofpr_func as usize)?.to_owned(),
                    address: p.dofpr_addr,
                    offsets: offsets(fire, p.dofpr_offidx, p.dofpr_noffs)?,
                    enabled_offsets: offsets(enabled, p.dofpr_enoffidx, p.dofpr_nenoffs)?,
                    arguments,
                })
            }),
        )?;
    }
    Ok(ident)
}

/// Visit every physical probe instance in a DOF section, including same-name
/// probes in different functions. A later malformed row can still return an
/// error; publish the collected instances only after this call succeeds.
pub fn deserialize_probe_instances(
    buf: &[u8],
    mut visit: impl FnMut(&str, Probe),
) -> Result<(), Error> {
    provider_rows(buf, |name, rows| {
        for row in rows {
            visit(name, row?);
        }
        Ok(())
    })
    .map(|_| ())
}

fn deserialize_raw_headers(buf: &[u8]) -> Result<(dof_hdr, Vec<dof_sec>), Error> {
    let hdr = dof_hdr::read_from_prefix(buf)
        .map_err(|_| Error::ParseError)?
        .0;
    if hdr.dofh_secsize as usize != size_of::<dof_sec>() {
        return Err(Error::ParseError);
    }
    let start = usize::try_from(hdr.dofh_secoff).map_err(|_| Error::ParseError)?;
    let size = (hdr.dofh_secnum as usize)
        .checked_mul(size_of::<dof_sec>())
        .ok_or(Error::ParseError)?;
    let table = buf
        .get(start..)
        .and_then(|tail| tail.get(..size))
        .ok_or(Error::ParseError)?;
    let sections = table
        .chunks_exact(size_of::<dof_sec>())
        .map(|chunk| dof_sec::read_from_bytes(chunk).map_err(|_| Error::ParseError))
        .collect::<Result<_, _>>()?;
    Ok((hdr, sections))
}

/// Simple container for raw DOF data, including header and sections.
#[derive(Clone, Debug)]
pub struct RawSections {
    /// The DOF header.
    pub header: dof_hdr,
    /// A list of each section, along with its raw bytes.
    pub sections: Vec<(dof_sec, Vec<u8>)>,
}

/// Deserialize the raw C-structs for the file header and each section header, along with the byte
/// array for those sections.
pub fn deserialize_raw_sections(buf: &[u8]) -> Result<RawSections, Error> {
    let (file_headers, section_headers) = deserialize_raw_headers(buf)?;
    let sections = section_headers
        .into_iter()
        .map(|header| Ok((header, section_bytes(buf, &header)?.to_vec())))
        .collect::<Result<_, Error>>()?;
    Ok(RawSections {
        header: file_headers,
        sections,
    })
}

/// Deserialize a `Section` from a slice of DOF bytes
pub fn deserialize_section(buf: &[u8]) -> Result<Section, Error> {
    let mut providers = BTreeMap::new();
    let ident = provider_rows(buf, |name, rows| {
        let probes = rows
            .map(|row| row.map(|p| (p.name.clone(), p)))
            .collect::<Result<_, _>>()?;
        providers.insert(
            name.to_owned(),
            Provider {
                name: name.to_owned(),
                probes,
            },
        );
        Ok(())
    })?;
    Ok(Section { ident, providers })
}

/// Return true if the given byte slice is a DOF section of an object file.
pub fn is_dof_section(buf: &[u8]) -> bool {
    buf.len() >= DOF_MAGIC.len() && buf.starts_with(&DOF_MAGIC)
}

/// Return the raw byte blobs for each DOF section in the given object file
pub fn collect_dof_sections<P: AsRef<Path>>(path: P) -> Result<Vec<Vec<u8>>, Error> {
    let data = std::fs::read(path)?;
    match Object::parse(&data)? {
        Object::Elf(elf) => Ok(elf
            .section_headers
            .iter()
            .filter_map(|section| {
                let start = section.sh_offset as usize;
                let end = start + section.sh_size as usize;
                if is_dof_section(&data[start..end]) {
                    Some(data[start..end].to_vec())
                } else {
                    None
                }
            })
            .collect()),
        Object::Mach(goblin::mach::Mach::Binary(mach)) => Ok(mach
            .segments
            .sections()
            .flatten()
            .filter_map(|item| {
                if let Ok((_, section_data)) = item {
                    if is_dof_section(section_data) {
                        Some(section_data.to_vec())
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect()),
        _ => Err(Error::UnsupportedObjectFile),
    }
}

/// Extract DOF sections from the given object file (ELF or Mach-O)
pub fn extract_dof_sections<P: AsRef<Path>>(path: P) -> Result<Vec<Section>, Error> {
    collect_dof_sections(path)?
        .into_iter()
        .map(|sect| Section::from_bytes(&sect))
        .collect()
}
