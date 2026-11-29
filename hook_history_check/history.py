import re
from typing import List, NamedTuple, Optional, Tuple
from .load import InputError


class FileDiff(NamedTuple):
    path: str
    readable: bool
    new: bool
    deleted: bool
    added: List[Tuple[int, str]]
    removed: List[str]


class Commit(NamedTuple):
    hash: str
    files: List[FileDiff]


def _file(lines: List[str]) -> FileDiff:
    unreadable = FileDiff('', False, False, False, [], [])
    if not lines[0].startswith('diff --git '):
        return unreadable
    new = False
    deleted = False
    plus = None  # type: Optional[str]
    minus = None  # type: Optional[str]
    rename = None  # type: Optional[str]
    hunk = len(lines)
    for i, line in enumerate(lines[1:], 1):
        if line.startswith('@@'):
            hunk = i
            break
        if line.startswith('new file mode'):
            new = True
        elif line.startswith('deleted file mode'):
            deleted = True
        elif line.startswith('+++ ') and plus is None:
            plus = line[4:].rstrip('\t')
        elif line.startswith('--- ') and minus is None:
            minus = line[4:].rstrip('\t')
        elif line.startswith('rename to ') and rename is None:
            rename = line[10:]
    path = None  # type: Optional[str]
    if plus is not None and plus != '/dev/null':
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
    for line in lines[hunk:]:
        if line.startswith('@@'):
            match = re.match(r'\A@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@', line)
            if not match:
                raise InputError('bad hunk header')
            number = int(match.group(1))
        elif line.startswith('+'):
            added.append ( (number, line[1:]) )
            number += 1
        elif line.startswith('-'):
            removed.append(line[1:])
        elif not line or line.startswith(' '):
            number += 1
        elif not line.startswith('\\'):
            raise InputError('malformed hunk')
    return FileDiff(path, True, new, deleted, added, removed)


def _files(lines: List[str]) -> List[FileDiff]:
    starts = [i for i, line in enumerate(lines) if line.startswith('diff ')]
    return [_file(lines[start:starts[index + 1] if index + 1 < len(starts) else len(lines)]) for index, start in enumerate(starts)]


def parse_history(text: str) -> List[Commit]:
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    lines = [line[:-1] if line.endswith('\r') else line for line in lines]
    if not any(line.strip() for line in lines):
        raise InputError('input is empty')
    starts = [i for i, line in enumerate(lines) if re.match(r'\Acommit [0-9a-f]{40}(?: .*)?\Z', line)]
    if starts:
        if any(line.strip() for line in lines[:starts[0]]):
            raise InputError('text before the first commit line')
        return [Commit(lines[start][7:47], _files(lines[start + 1:starts[i + 1] if i + 1 < len(starts) else len(lines)])) for i, start in enumerate(starts)]
    if any(line.startswith('diff --git ') for line in lines):
        return [Commit('no-commit', _files(lines))]
    raise InputError('input has no commits or diffs')
