//! Which file a program's name means, and whether it is still that file.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

use penv_cloud::error::printable;
use sha2::{Digest, Sha256};

use super::approval::Approval;
use super::{refused, supported};
use crate::error::CliError;

/// The program a person is asked to allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub name: String,
    /// The first match on PATH.
    pub at: PathBuf,
    /// The file it leads to, which is the one allowed.
    pub path: PathBuf,
    pub sha256: String,
}

/// The folder whose programs are never used: the nearest one above `cwd` with a
/// `.git`, or `cwd`.
pub fn repository(cwd: &Path) -> PathBuf {
    let mut above = cwd.ancestors();
    let found = above.find(|dir| dir.join(".git").exists());
    found.unwrap_or(cwd).to_path_buf()
}

/// The first `name` on `path`, which is the person's PATH. Folders that are
/// relative or inside `repository` are passed over. A match that will not do is
/// refused, and the next one is not tried.
pub fn find(title: &str, name: &str, path: &OsStr, repository: &Path) -> Result<Found, CliError> {
    supported()?;
    let install = || {
        format!(
            "Install {title}'s own {name} binary, put its folder first on PATH, and run this again."
        )
    };
    let outside = |at: &Path| {
        let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        !at.starts_with(repository) && !real(at).starts_with(real(repository))
    };
    let folders = std::env::split_paths(path);
    let mut matches = folders
        .filter(|folder| folder.is_absolute() && outside(folder))
        .map(|folder| folder.join(name))
        .filter(|at| at.metadata().is_ok_and(|meta| runnable(&meta)));
    let Some(at) = matches.next() else {
        return Err(refused(
            "program_not_found",
            format!(
                "{title} is read with the program {name}, and it is not on PATH outside this repository. Nothing ran."
            ),
            install(),
        ));
    };
    let shown = printable(&at.display().to_string());
    let unread = |_| {
        refused(
            "program_unreadable",
            format!("penv cannot read {shown}, so it cannot check it. Nothing ran."),
            install(),
        )
    };
    let path = at.canonicalize().map_err(unread)?;
    if !outside(&path) {
        return Err(refused(
            "program_in_repository",
            format!(
                "{shown} leads into this repository, whose files anyone who changes it can replace. Nothing ran."
            ),
            install(),
        ));
    }
    let mut file = Opened::open(&path).map_err(unread)?;
    if !native(&file.head().map_err(unread)?, cfg!(target_os = "macos")) {
        return Err(refused(
            "program_not_native",
            format!(
                "{shown} is a script, or not a program of this system, so its hash would not cover the program it starts. Nothing ran."
            ),
            install(),
        ));
    }
    if path.file_name() != Some(OsStr::new(name)) {
        return Err(refused(
            "program_other_name",
            format!(
                "{shown} leads to {}, which is another program. Nothing ran.",
                file.shown()
            ),
            install(),
        ));
    }
    let sha256 = file.hash().map_err(unread)?;
    Ok(Found {
        name: name.to_string(),
        at,
        path,
        sha256,
    })
}

/// The allowed file, opened and just checked against its hash.
pub(super) fn allowed(approval: &Approval, provider: &str) -> Result<Opened, CliError> {
    let opened = Opened::open(&approval.path).and_then(|mut file| {
        let sha256 = file.hash()?;
        Ok((file, sha256))
    });
    let name = &approval.program;
    let shown = printable(&approval.path.display().to_string());
    let why = match opened {
        Ok((file, sha256)) if sha256 == approval.sha256 => return Ok(file),
        Ok(_) => format!("{shown} is not the file that was allowed."),
        Err(_) => format!("{shown} was allowed, and penv cannot read it now."),
    };
    Err(refused(
        "program_changed",
        format!("{provider} needs the program {name}. {why} Nothing ran."),
        format!(
            "If {name} was upgraded, ask the person to run `penv provider add {provider}` in their own terminal."
        ),
    ))
}

/// One file, held open from its check to its start.
pub(super) struct Opened {
    file: File,
    path: PathBuf,
    stamp: Stamp,
}

impl Opened {
    fn open(path: &Path) -> io::Result<Opened> {
        // Asked first: opening a pipe would wait for its other end.
        if !path.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = File::open(path)?;
        let stamp = stamp(&file.metadata()?);
        Ok(Opened {
            file,
            path: path.to_path_buf(),
            stamp,
        })
    }

    pub fn shown(&self) -> String {
        printable(&self.path.display().to_string())
    }

    fn head(&mut self) -> io::Result<Vec<u8>> {
        let mut head = Vec::new();
        self.file.by_ref().take(8).read_to_end(&mut head)?;
        self.file.rewind()?;
        Ok(head)
    }

    /// The sha256 of the whole file, unless it changed on the way.
    fn hash(&mut self) -> io::Result<String> {
        let mut hash = Sha256::new();
        let mut chunk = vec![0; 1 << 16];
        self.file.rewind()?;
        loop {
            match self.file.read(&mut chunk)? {
                0 => break,
                read => hash.update(&chunk[..read]),
            }
        }
        self.unchanged()?;
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Whether the file is as it was when it was opened, and `path` still leads
    /// to it.
    pub fn unchanged(&self) -> io::Result<()> {
        let same = |meta: Metadata| stamp(&meta) == self.stamp;
        if same(self.file.metadata()?) && same(self.path.metadata()?) {
            return Ok(());
        }
        Err(io::ErrorKind::StaleNetworkFileHandle.into())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The open file itself, which nothing can take the place of.
    #[cfg(target_os = "linux")]
    pub fn by_descriptor(&self) -> PathBuf {
        use std::os::fd::AsRawFd;
        format!("/proc/self/fd/{}", self.file.as_raw_fd()).into()
    }
}

/// Whether `head` starts a program the system runs by itself.
fn native(head: &[u8], macos: bool) -> bool {
    let Some(magic) = head.first_chunk::<4>() else {
        return false;
    };
    if !macos {
        return magic == b"\x7fELF";
    }
    match u32::from_be_bytes(*magic) {
        0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe => true,
        // Several processors in one file. A Java class starts the same way, and
        // its version, 45 or more, stands where the count does.
        0xcafe_babe | 0xcafe_babf => {
            let count = head.get(4..8).and_then(|count| count.try_into().ok());
            count.is_some_and(|count| u32::from_be_bytes(count) < 45)
        }
        _ => false,
    }
}

/// What moves when a file is written or another takes its place.
#[cfg(unix)]
type Stamp = [i64; 7];

#[cfg(unix)]
fn stamp(meta: &Metadata) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    [
        meta.dev().cast_signed(),
        meta.ino().cast_signed(),
        meta.size().cast_signed(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    ]
}

#[cfg(unix)]
fn runnable(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.is_file() && meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
type Stamp = (u64, Option<std::time::SystemTime>);

#[cfg(not(unix))]
fn stamp(meta: &Metadata) -> Stamp {
    (meta.len(), meta.modified().ok())
}

#[cfg(not(unix))]
fn runnable(meta: &Metadata) -> bool {
    meta.is_file()
}

#[cfg(test)]
mod tests {
    use super::native;

    #[test]
    fn a_native_program_is_known_by_its_first_bytes() {
        let elf = b"\x7fELF\x02\x01\x01\x00";
        let macho = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01";
        let fat = b"\xca\xfe\xba\xbe\x00\x00\x00\x02";
        let java = b"\xca\xfe\xba\xbe\x00\x00\x00\x34";
        assert!(native(elf, false) && !native(elf, true));
        assert!(native(macho, true) && !native(macho, false));
        assert!(native(fat, true) && !native(java, true));
        for script in [&b"#!/bin/s"[..], b"echo hi\n", b"", b"\x7fE"] {
            assert!(!native(script, true) && !native(script, false));
        }
    }
}
