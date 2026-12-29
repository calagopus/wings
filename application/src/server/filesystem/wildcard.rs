use crate::server::filesystem::{
    RequestIgnored, VIRTUAL_PATH_MESSAGE,
    cap::FileType,
    virtualfs::{IgnoreVerdict, IsIgnoredFn, VirtualReadableFilesystem},
};
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_MATCHES: usize = 10_000;
const MAX_GLOBS: usize = 100;

pub enum WildcardError {
    Failed(Cow<'static, str>),
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for WildcardError {
    fn from(err: E) -> Self {
        Self::Internal(err.into())
    }
}

struct Glob {
    matcher: ignore::gitignore::Gitignore,
    max_depth: Option<usize>,
}

impl Glob {
    fn matches(&self, path: &Path, is_dir: bool) -> bool {
        !path.as_os_str().is_empty() && self.matcher.matched(path, is_dir).is_ignore()
    }

    fn may_match_below(&self, directory: &Path) -> bool {
        self.max_depth
            .is_none_or(|max_depth| directory.components().count() < max_depth)
    }

    fn into_filter(self, root: PathBuf) -> IsIgnoredFn {
        IsIgnoredFn::from(move |file_type: FileType, path: PathBuf| {
            let Ok(relative) = path.strip_prefix(&root) else {
                return IgnoreVerdict::Skip;
            };

            if relative
                .parent()
                .is_some_and(|parent| self.matches(parent, true))
            {
                IgnoreVerdict::Skip
            } else if self.matches(relative, file_type.is_dir()) {
                IgnoreVerdict::Keep(path)
            } else if file_type.is_dir() && self.may_match_below(relative) {
                IgnoreVerdict::Descend(path)
            } else {
                IgnoreVerdict::Skip
            }
        })
    }
}

struct Pattern {
    prefix: PathBuf,
    glob: Option<Glob>,
}

impl Pattern {
    fn parse(pattern: &str) -> Result<Self, WildcardError> {
        let invalid = || WildcardError::Failed(format!("invalid file pattern `{pattern}`").into());

        let segments: Vec<&str> = pattern.split('/').collect();
        if segments.contains(&"..") {
            return Err(invalid());
        }

        let literals = segments
            .iter()
            .take_while(|segment| !segment.contains(['*', '?', '[', '{', '\\']))
            .count();
        let (prefix, rest) = segments.split_at(literals);
        let prefix: PathBuf = prefix
            .iter()
            .filter(|segment| !matches!(**segment, "" | "."))
            .collect();

        if rest.is_empty() {
            if prefix.as_os_str().is_empty() {
                return Err(invalid());
            }

            return Ok(Self { prefix, glob: None });
        }

        let rest = rest.join("/");
        let mut builder = ignore::gitignore::GitignoreBuilder::new("");
        builder.allow_unclosed_class(false);
        // the slash anchors the pattern and keeps a leading `!` or `#` literal
        builder
            .add_line(None, &format!("/{rest}"))
            .map_err(|_| invalid())?;

        Ok(Self {
            prefix,
            glob: Some(Glob {
                matcher: builder.build().map_err(|_| invalid())?,
                max_depth: (!rest.contains("**")).then(|| rest.split('/').count()),
            }),
        })
    }

    fn parse_all(patterns: &[compact_str::CompactString]) -> Result<Vec<Self>, WildcardError> {
        let patterns = patterns
            .iter()
            .map(|pattern| Self::parse(pattern))
            .collect::<Result<Vec<_>, _>>()?;

        if patterns.iter().filter(|p| p.glob.is_some()).count() > MAX_GLOBS {
            return Err(WildcardError::Failed(
                format!("more than {MAX_GLOBS} file patterns given").into(),
            ));
        }

        Ok(patterns)
    }
}

async fn collect_matches(
    filesystem: Arc<dyn VirtualReadableFilesystem>,
    root: PathBuf,
    prefix: PathBuf,
    is_ignored: IsIgnoredFn,
    mut matches: Vec<PathBuf>,
) -> Result<Vec<PathBuf>, WildcardError> {
    tokio::task::spawn_blocking(move || {
        let mut walker = match filesystem.walk_dir(&root, is_ignored) {
            Ok(walker) => walker,
            Err(err) => {
                tracing::debug!(
                    path = %root.display(),
                    "failed to open directory while expanding wildcards: {err:#}"
                );

                return Ok(matches);
            }
        };

        while let Some(entry) = walker.next_entry() {
            let path = match entry {
                Ok((_, path)) => path,
                Err(err) => {
                    tracing::warn!(
                        "failed to read directory entry while expanding wildcards: {err:#}"
                    );
                    continue;
                }
            };

            if matches.len() >= MAX_MATCHES {
                return Err(WildcardError::Failed(
                    format!("file patterns match more than {MAX_MATCHES} files").into(),
                ));
            }

            matches.push(prefix.join(path.strip_prefix(&root)?));
        }

        Ok(matches)
    })
    .await?
}

fn remove_nested(mut matches: Vec<PathBuf>) -> Vec<PathBuf> {
    matches.sort_unstable();
    matches.dedup_by(|path, kept| path.starts_with(kept));

    matches
}

/// Expands `patterns` to paths relative to `root`, a directory of `filesystem`.
pub async fn expand(
    filesystem: &Arc<dyn VirtualReadableFilesystem>,
    root: &Path,
    patterns: &[compact_str::CompactString],
) -> Result<Vec<PathBuf>, WildcardError> {
    let mut matches = Vec::new();

    for Pattern { prefix, glob } in Pattern::parse_all(patterns)? {
        let Some(glob) = glob else {
            matches.push(prefix);
            continue;
        };

        let walk_root = root.join(&prefix);
        let is_ignored = glob.into_filter(walk_root.clone());
        matches =
            collect_matches(filesystem.clone(), walk_root, prefix, is_ignored, matches).await?;
    }

    Ok(remove_nested(matches))
}

/// Like [`expand`], but for archiving the matches into `destination`.
pub async fn expand_archivable(
    filesystem: &Arc<dyn VirtualReadableFilesystem>,
    root: &Path,
    patterns: &[compact_str::CompactString],
    destination: Option<&Path>,
) -> Result<Vec<PathBuf>, WildcardError> {
    if !filesystem.is_primary_server_fs() {
        return Err(WildcardError::Failed(
            "file patterns are not supported in this directory".into(),
        ));
    }

    let mut matches = expand(filesystem, root, patterns).await?;
    if let Some(destination) = destination {
        matches.retain(|path| root.join(path) != destination);
    }

    if matches.is_empty() {
        return Err(WildcardError::Failed("no files matched".into()));
    }

    Ok(matches)
}

/// Like [`expand`], but for removing the matches: `root` is a server path that may lead
/// into a mount.
pub async fn expand_removable(
    server: &crate::server::Server,
    root: &Path,
    patterns: &[compact_str::CompactString],
    ignored: &RequestIgnored,
) -> Result<Vec<PathBuf>, WildcardError> {
    let mut matches = Vec::new();

    for Pattern { prefix, glob } in Pattern::parse_all(patterns)? {
        let Some(glob) = glob else {
            if server
                .filesystem
                .async_is_protected_path(&root.join(&prefix))
                .await
            {
                return Err(WildcardError::Failed(VIRTUAL_PATH_MESSAGE.into()));
            }

            matches.push(prefix);
            continue;
        };

        let server_root = server.filesystem.relative_path(&root.join(&prefix));
        let (walk_root, filesystem) = server
            .filesystem
            .resolve_writable_fs_ignoring(server, &server_root, ignored)
            .await;

        let is_ignored = glob
            .into_filter(walk_root.clone())
            .merge(IsIgnoredFn::from({
                let server = server.clone();
                let walk_root = walk_root.clone();

                move |_: FileType, path: PathBuf| match path.strip_prefix(&walk_root) {
                    Ok(relative)
                        if !server
                            .filesystem
                            .is_at_or_below_mount(&server_root, relative) =>
                    {
                        IgnoreVerdict::Keep(path)
                    }
                    _ => IgnoreVerdict::Skip,
                }
            }));
        matches = collect_matches(filesystem, walk_root, prefix, is_ignored, matches).await?;
    }

    let mut removable = Vec::with_capacity(matches.len());
    for path in matches {
        if !server
            .filesystem
            .async_is_protected_path(&root.join(&path))
            .await
        {
            removable.push(path);
        }
    }

    Ok(remove_nested(removable))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::Server;

    // expand
    #[test]
    fn patterns_resolve_to_their_topmost_matches() -> Result<(), anyhow::Error> {
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("", &["*.log"], &[".hidden.log", "a.log"]),
            (
                "",
                &["*"],
                &[".hidden.log", "a.log", "b.txt", "other", "sub"],
            ),
            ("", &["*/"], &["other", "sub"]),
            ("", &["[ab].*"], &["a.log", "b.txt"]),
            ("", &["sub/*"], &["sub/.env", "sub/a.log", "sub/deep"]),
            (
                "",
                &["**/*.log"],
                &[".hidden.log", "a.log", "sub/a.log", "sub/deep/c.log"],
            ),
            (
                "",
                &["**/*.log", "a.*", "**/deep/"],
                &[".hidden.log", "a.log", "sub/a.log", "sub/deep"],
            ),
            ("", &["sub/deep/*", "sub/a.log", "s*"], &["sub"]),
            ("", &["*.none"], &[]),
            ("sub", &["*.log"], &["a.log"]),
        ];

        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let base = server.filesystem.base_path.to_path_buf();
            for file in [
                ".hidden.log",
                "a.log",
                "b.txt",
                "other/x.txt",
                "sub/.env",
                "sub/a.log",
                "sub/deep/c.log",
            ] {
                let file = base.join(file);
                if let Some(parent) = file.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(file, "contents")?;
            }

            for (root, patterns, expected) in cases {
                let (path, filesystem) = server
                    .filesystem
                    .resolve_readable_fs(&server, Path::new(root))
                    .await;
                let compact: Vec<compact_str::CompactString> =
                    patterns.iter().map(|pattern| (*pattern).into()).collect();
                let Ok(mut found) = expand(&filesystem, &path, &compact).await else {
                    anyhow::bail!("{root:?} {patterns:?} failed to expand");
                };
                found.sort();
                let mut expected: Vec<PathBuf> = expected.iter().map(PathBuf::from).collect();
                expected.sort();

                assert_eq!(found, expected, "{root:?} {patterns:?}");
            }

            Ok(())
        })
    }
}
