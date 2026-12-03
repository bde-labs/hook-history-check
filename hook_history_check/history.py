import re
from datetime import datetime, timezone
from typing import List, NamedTuple, Optional, Tuple
from .load import InputError


class FileDiff(NamedTuple):
    path: str
    readable: bool
    new: bool
    deleted: bool
    added: List[Tuple[int, str]]
    removed: List[str]
    aliases: Tuple[str, ...] = ()
    content_unreadable: bool = False
    new_lines: Tuple[Tuple[int, str, bool], ...] = ()
    old_lines: Tuple[Tuple[int, str, bool], ...] = ()
    executable: bool = False


class Commit(NamedTuple):
    hash: str
    files: List[FileDiff]
    parents: Optional[Tuple[str, ...]] = None
    merge: bool = False
    records: Optional[Tuple[Tuple[FileDiff, ...], ...]] = None


def _epoch_header(line: str) -> bool:
    """Recognize the epoch timestamp used by diff -N for a missing file."""
    if '\t' not in line:
        return False
    try:
        timestamp = line.split('\t', 1)[1].strip()
        match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]+))?\s*([+-][0-9]{2}:?[0-9]{2})', timestamp)
        if not match or (match.group(2) and any(char != '0' for char in match.group(2))):
            return False
        stamp = datetime.strptime(match.group(1) + match.group(3), '%Y-%m-%d %H:%M:%S%z')
        return stamp.tzinfo is not None and stamp.astimezone(timezone.utc) == datetime(1970, 1, 1, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return False


EMPTY_BLOB_SHA1 = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'
EMPTY_BLOB_SHA256 = '473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813'


def _empty_blob_index_kind(line: str) -> Optional[str]:
    match = re.fullmatch(r'index ([0-9a-f]+)\.\.([0-9a-f]+)(?: [0-7]+)?', line)
    if not match:
        return None
    old_hash, new_hash = match.group(1), match.group(2)

    def is_zero(value: str) -> bool:
        return len(value) >= 7 and all(ch == '0' for ch in value)

    def is_empty(value: str) -> bool:
        return len(value) >= 7 and (EMPTY_BLOB_SHA1.startswith(value) or EMPTY_BLOB_SHA256.startswith(value))

    if is_zero(old_hash) and is_empty(new_hash):
        return 'new'
    if is_empty(old_hash) and is_zero(new_hash):
        return 'deleted'
    return None


def _file(lines: List[str]) -> FileDiff:
    unreadable = FileDiff('', False, False, False, [], [])
    recursive = (lines[0].startswith('diff ')
                 and not lines[0].startswith(('diff --git ', 'diff --cc ', 'diff --combined ')))
    if (recursive
            and len(lines) >= 3 and lines[1].startswith('--- ') and lines[2].startswith('+++ ')):
        lines = lines[1:]
    git_header = lines[0].startswith('diff --git ')
    if not git_header and not lines[0].startswith('--- '):
        return unreadable
    new = False
    deleted = False
    old_mode = False
    executable = False
    new_mode = False
    rename_from = False
    rename_to = False
    copy_from = False
    copy_to = False
    similarity = None  # type: Optional[int]
    has_dissimilarity = False
    has_index = False
    empty_blob_kind = None  # type: Optional[str]
    plus = None  # type: Optional[str]
    minus = None  # type: Optional[str]
    rename = None  # type: Optional[str]
    old_epoch = new_epoch = False
    content_unreadable = False
    hunk = len(lines)
    for i, line in enumerate(lines):
        if line.startswith('@@'):
            hunk = i
            break
        if (line == 'GIT binary patch'
                or (line.startswith('Binary files ') and line.endswith(' differ'))):
            # Neither suppressed diffs nor Git binary patches expose source lines.
            content_unreadable = True
            break
        if line.startswith('new file mode'):
            new = True
            executable = line.strip() == 'new file mode 100755'
        elif line.startswith('deleted file mode'):
            deleted = True
        elif line.startswith('old mode '):
            old_mode = True
        elif line.startswith('new mode '):
            new_mode = True
        elif line.startswith('index '):
            has_index = True
            empty_blob_kind = _empty_blob_index_kind(line)
        elif line.startswith('similarity index '):
            match = re.fullmatch(r'similarity index ([0-9]+)%', line)
            similarity = int(match.group(1)) if match else -1
        elif line.startswith('dissimilarity index '):
            has_dissimilarity = True
        elif line.startswith('rename from '):
            rename_from = True
        elif line.startswith('copy from '):
            copy_from = True
        elif line.startswith('copy to '):
            copy_to = True
            if rename is None:
                rename = line[8:]
        elif line.startswith('+++ ') and plus is None:
            plus = line[4:].split('\t', 1)[0]
            new_epoch = _epoch_header(line)
        elif line.startswith('--- ') and minus is None:
            minus = line[4:].split('\t', 1)[0]
            old_epoch = _epoch_header(line)
        elif line.startswith('rename to ') and rename is None:
            rename_to = True
            rename = line[10:]
    path = None  # type: Optional[str]
    aliases = ()  # type: Tuple[str, ...]
    if not git_header:
        if plus is None or minus is None:
            return unreadable
        new = minus == '/dev/null' or old_epoch
        deleted = plus == '/dev/null' or new_epoch
        path = (minus if deleted else plus)
        git_style = minus.startswith('a/') and plus.startswith('b/') and minus[2:] == plus[2:]
        if git_style:
            path = path[2:]
        elif not recursive and ((minus == '/dev/null' and plus.startswith('b/')) or
                                (plus == '/dev/null' and minus.startswith('a/'))):
            # The prefix may be Git's marker or a literal directory name.
            aliases = (path[2:],)
        if recursive and minus != '/dev/null' and plus != '/dev/null':
            shared = []  # type: List[str]
            for old_part, new_part in zip(reversed(minus.split('/')), reversed(plus.split('/'))):
                if not old_part or old_part != new_part:
                    break
                shared.append(old_part)
            if shared:
                path = '/'.join(reversed(shared))
    elif plus is not None and plus != '/dev/null':
        if not plus.startswith('b/'):
            return unreadable
        path = plus[2:]
    elif plus == '/dev/null' and minus is not None:
        if not minus.startswith('a/'):
            return unreadable
        path = minus[2:]
    elif rename is not None:
        path = rename
    else:
        header = lines[0][len('diff --git '):]
        if header.startswith('a/') and len(header) >= 5 and (len(header) - 5) % 2 == 0:
            length = (len(header) - 5) // 2
            if header[length + 2:length + 5] == ' b/' and header[2:length + 2] == header[length + 5:]:
                path = header[2:length + 2]
    if not path or path.startswith('"'):
        return unreadable
    added = []  # type: List[Tuple[int, str]]
    removed = []  # type: List[str]
    number = 0
    old_left = new_left = 0
    seen_hunk = False
    new_lines = []  # type: List[Tuple[int, str, bool]]
    old_lines = []  # type: List[Tuple[int, str, bool]]
    old_number = 0
    for line in lines[hunk:]:
        if not line and seen_hunk and old_left == new_left == 0:
            # Git may separate commits with an empty line after the final hunk.
            continue
        if line.startswith('@@'):
            if seen_hunk and (old_left or new_left):
                raise InputError('malformed hunk')
            match = re.match(r'\A@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@', line)
            if not match:
                raise InputError('bad hunk header')
            old_number = int(match.group(1))
            old_left = int(match.group(2) if match.group(2) is not None else '1')
            new_left = int(match.group(4) if match.group(4) is not None else '1')
            number = int(match.group(3))
            seen_hunk = True
        elif line.startswith('+'):
            added.append ( (number, line[1:]) )
            new_lines.append((number, line[1:], True))
            number += 1
            new_left -= 1
        elif line.startswith('-'):
            removed.append(line[1:])
            old_lines.append((old_number, line[1:], True))
            old_number += 1
            old_left -= 1
        elif not line or line.startswith(' '):
            new_lines.append((number, line[1:] if line.startswith(' ') else '', False))
            old_lines.append((old_number, line[1:] if line.startswith(' ') else '', False))
            number += 1
            old_number += 1
            old_left -= 1
            new_left -= 1
        elif not line.startswith('\\'):
            raise InputError('malformed hunk')
        if old_left < 0 or new_left < 0:
            raise InputError('malformed hunk')
    if seen_hunk and (old_left or new_left):
        raise InputError('malformed hunk')
    if not seen_hunk and not content_unreadable:
        if plus is not None or minus is not None:
            raise InputError('content diff has no hunk')
        if git_header:
            has_rename_or_copy_meta = (
                rename_from or rename_to or copy_from or copy_to
                or similarity is not None or has_dissimilarity
            )
            pure_mode_change = (
                old_mode and new_mode and not new and not deleted
                and not has_index and not has_rename_or_copy_meta
            )
            pure_rename_or_copy = (
                ((rename_from and rename_to and not copy_from and not copy_to)
                 or (copy_from and copy_to and not rename_from and not rename_to))
                and not new and not deleted
                and similarity == 100 and not has_dissimilarity and not has_index
            )
            empty_file_change = (new and empty_blob_kind == 'new') or (deleted and empty_blob_kind == 'deleted')
            if not (pure_mode_change or pure_rename_or_copy or empty_file_change):
                raise InputError('truncated git diff block')
    return FileDiff(path, True, new, deleted, added, removed, aliases, content_unreadable, tuple(new_lines), tuple(old_lines), executable)


def _files(lines: List[str]) -> List[FileDiff]:
    starts = []  # type: List[int]
    seen_hunk = False
    old_left = new_left = 0
    in_hunk = False
    for i, line in enumerate(lines):
        if line.startswith(('diff ', 'Only in ')):
            starts.append(i)
            seen_hunk = in_hunk = False
            continue
        if in_hunk and old_left <= 0 and new_left <= 0:
            in_hunk = False
        if (not in_hunk and line.startswith('--- ') and i + 1 < len(lines)
                and lines[i + 1].startswith('+++ ') and (not starts or seen_hunk)):
            starts.append(i)
            seen_hunk = False
        match = re.match(r'\A@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@', line)
        if match:
            old_left = int(match.group(1) if match.group(1) is not None else '1')
            new_left = int(match.group(2) if match.group(2) is not None else '1')
            seen_hunk = in_hunk = True
        elif in_hunk:
            if line.startswith('-'):
                old_left -= 1
            elif line.startswith('+'):
                new_left -= 1
            elif not line or line.startswith(' '):
                old_left -= 1
                new_left -= 1
    return [_file(lines[start:starts[index + 1] if index + 1 < len(starts) else len(lines)]) for index, start in enumerate(starts)]


def _has_merge_header(lines: List[str]) -> bool:
    """Return True if a Git commit header includes a Merge: line before the body or diff."""
    for line in lines:
        if not line or line.startswith(('diff ', 'Only in ', '--- ')):
            return False
        if re.fullmatch(r'Merge:\s+[0-9a-f]{4,64}(?:\s+[0-9a-f]{4,64})+', line):
            return True
    return False


def parse_history(text: str) -> List[Commit]:
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    lines = [line[:-1] if line.endswith('\r') else line for line in lines]
    if not any(line.strip() for line in lines):
        raise InputError('input is empty')
    starts = [i for i, line in enumerate(lines) if re.match(r'\Acommit (?:[0-9a-f]{40}|[0-9a-f]{64})(?: .*)?\Z', line)]
    if starts:
        if any(line.strip() for line in lines[:starts[0]]):
            raise InputError('text before the first commit line')
        commits = []
        for i, start in enumerate(starts):
            header = lines[start][7:]
            commit_hash = header.split(' ', 1)[0]
            marker = re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64}) parents:((?:[0-9a-f]{40}|[0-9a-f]{64})(?: (?:[0-9a-f]{40}|[0-9a-f]{64}))*)?', header)
            parents = tuple(marker.group(1).split()) if marker and marker.group(1) else (() if marker else None)
            body = lines[start + 1:starts[i + 1] if i + 1 < len(starts) else len(lines)]
            is_merge = (parents is not None and len(parents) > 1) or _has_merge_header(body)
            commit_files = _files(body)
            if commits and commits[-1].hash == commit_hash:
                prev = commits[-1]
                prev_records = prev.records if prev.records is not None else (tuple(prev.files),)
                merged_parents = prev.parents
                if parents is not None and (merged_parents is None or len(parents) > len(merged_parents)):
                    merged_parents = parents
                commits[-1] = Commit(
                    commit_hash,
                    prev.files + commit_files,
                    merged_parents,
                    prev.merge or is_merge,
                    prev_records + (tuple(commit_files),),
                )
            else:
                commits.append(Commit(commit_hash, commit_files, parents, is_merge))
        return commits
    files = _files(lines)
    if files:
        return [Commit('no-commit', files)]
    raise InputError('input has no commits or diffs')
