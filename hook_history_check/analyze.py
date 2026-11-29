import json
import re
from typing import List, NamedTuple, Tuple
from .history import Commit


class Finding(NamedTuple):
    commit_index: int
    kind: str
    path: str
    line: int
    text: str


ORDER = ['hook-added', 'hidden-run', 'hidden-file', 'transient', 'unreadable-diff']
HOOK = re.compile(r'"(preinstall|install|postinstall|prepare|preprepare|postprepare|prepublish)"\s*:')
HOOK_KEY_END = re.compile(r'"(preinstall|install|postinstall|prepare|preprepare|postprepare|prepublish)"\s*$')
DOT = re.compile(r'\A\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)\Z')
JSON_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\]:,]|[^\s{}\[\]:,]+')


def _dependency_hooks(lines):
    """Find lifecycle keys, and fail closed when a partial hunk hides scope."""
    groups = []
    for line, value, added in lines:
        if not groups or line != groups[-1][-1][0] + 1:
            groups.append([])
        groups[-1].append((line, value, added))
    found = []
    for group in groups:
        tokens = [(m.group(), line, added) for line, value, added in group
                  for m in JSON_TOKEN.finditer(value)]
        known = bool(tokens and group[0][0] == 1 and tokens[0][0] == '{')
        stack = []
        values = {line: text for line, text, _ in group}
        standalone = {line for line, text, _ in group
                      if re.fullmatch(r'\s*"(?:\\.|[^"\\])*"\s*,?\s*', text)}
        visible_array = {line for line in standalone if
                         (line - 1 in standalone and values[line - 1].rstrip().endswith(',')) or
                         (line + 1 in standalone and values[line].rstrip().endswith(','))}
        for i, (token, line, added) in enumerate(tokens):
            if token in ('{', '['):
                key = None
                if token == '{' and i >= 2 and tokens[i-1][0] == ':':
                    try:
                        key = json.loads(tokens[i-2][0])
                    except (ValueError, TypeError):
                        pass
                parent_added = (tokens[i-2][2] if key is not None else False)
                stack.append((key if token == '{' else '[array]', parent_added))
            elif token in ('}', ']'):
                if stack:
                    stack.pop()
                else:
                    known = False
            elif token.startswith('"'):
                # An unknown-scope value can be a lifecycle command. Visible
                # array elements are not object values and need no warning.
                if (not known and line not in visible_array and added and (not stack or stack[-1][0] != '[array]')
                        and re.fullmatch(r'\s*"(?:\\.|[^"\\])*"\s*,?\s*', values[line])):
                    found.append((line, False, None))
                if i + 1 >= len(tokens) or tokens[i+1][0] != ':':
                    continue
                try:
                    key = json.loads(token)
                except (ValueError, TypeError):
                    continue
                if key != 'dependencies':
                    continue
                if i + 2 >= len(tokens):
                    if added:
                        found.append((line, False, None))
                    continue
                value, value_line, value_added = tokens[i+2]
                parent_added = bool(stack and stack[-1] == ('scripts', True))
                if value.startswith('"') and (added or value_added or parent_added):
                    if known and len(stack) == 2 and stack[0][0] is None and stack[-1][0] == 'scripts':
                        source = next((text for source_line, text, is_added in group
                                       if source_line == line and is_added), None)
                        single = (source is not None and
                                  re.fullmatch(r'\s*"(?:\\.|[^"\\])*"\s*:\s*"(?:\\.|[^"\\])*"\s*,?\s*', source))
                        found.append((line, True, source if line == value_line and single else None))
                    elif not known:
                        found.append((line, False, None))
        if any(key == 'scripts' and added for key, added in stack):
            # An added or renamed scripts object can hide a hook beyond the hunk.
            found.append((group[-1][0], False, None))
    return found


def _display(path: str) -> str:
    return path[:100].encode('unicode_escape').decode('ascii') + ('...' if len(path) > 100 else '')


def _normal(text: str) -> str:
    return text.strip().removesuffix(',').strip()


def analyze(commits: List[Commit]) -> List[Finding]:
    findings = []  # type: List[Finding]
    items = []  # type: List[Tuple[Finding, str, Tuple[str, ...]]]
    children = {}  # type: dict
    for commit in commits:
        for parent in commit.parents or ():
            children.setdefault(parent, []).append(commit.hash)

    def descendants(ancestor: str) -> set:
        pending = list(children.get(ancestor, ()))
        seen = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            pending.extend(children.get(current, ()))
        return seen
    for index, commit in enumerate(commits):
        for file in commit.files:
            if not file.readable or file.content_unreadable:
                findings.append(Finding(index, 'unreadable-diff', '', 0, commit.hash + ': unreadable-diff: some diff content could not be inspected'))
            if not file.readable:
                continue
            path = _display(file.path)
            parts = file.path.split('/')
            package = parts[-1] == 'package.json' and 'node_modules' not in parts
            if package:
                for line, in_scripts, source in _dependency_hooks(file.new_lines):
                    if in_scripts:
                        finding = Finding(index, 'hook-added', file.path, line,
                                          '{}: hook-added: {}:{}: added "dependencies" line'.format(commit.hash, path, line))
                        findings.append(finding)
                        if source is not None:
                            items.append((finding, _normal(source), file.aliases))
                    else:
                        findings.append(Finding(index, 'unreadable-diff', '', 0,
                                                commit.hash + ': unreadable-diff: dependencies script scope could not be inspected'))
                # The colon can be on a later line, including an unchanged context line.
                lines = file.new_lines
                for pos, (line, value, added) in enumerate(lines):
                    key = HOOK_KEY_END.search(value)
                    if not key:
                        continue
                    cursor = pos + 1
                    last_line = line
                    while cursor < len(lines) and lines[cursor][0] == last_line + 1:
                        next_line, next_value, next_added = lines[cursor]
                        if next_value.strip():
                            if next_value.lstrip().startswith(':') and (added or next_added):
                                finding = Finding(index, 'hook-added', file.path, line, '{}: hook-added: {}:{}: added "{}" line'.format(commit.hash, path, line, key.group(1)))
                                findings.append(finding)
                                # A partial diff cannot prove whether the full multiline hook
                                # was removed or merely reformatted in a later commit.
                            break
                        last_line = next_line
                        cursor += 1
                for line, value in file.added:
                    messages = []  # type: List[Tuple[str, str]]
                    hook = HOOK.search(value)
                    if hook:
                        messages.append(('hook-added', 'added "' + hook.group(1) + '" line'))
                    # Package JSON escapes double quotes inside script commands.
                    # Treat those quotes as token separators before inspecting paths.
                    words = re.split(r'''[\s"',;&|()]+''', value.replace(r'\"', '"'))
                    if any(DOT.match(word.split('/')[-1]) for word in words if word):
                        messages.append(('hidden-run', 'added line runs a dot-named local file'))
                    if re.search(r'>\s*/dev/null\s+2>&1|&>\s*/dev/null', value):
                        messages.append(('hidden-run', 'added line sends all output to /dev/null'))
                    for kind, message in messages:
                        finding = Finding(index, kind, file.path, line, '{}: {}: {}:{}: {}'.format(commit.hash, kind, path, line, message))
                        findings.append(finding)
                        items.append((finding, _normal(value), file.aliases))
            name = parts[-1]
            if file.new and name.startswith('.') and any(name.endswith(suffix) and len(name) > len(suffix) for suffix in ('.sh', '.js', '.cjs', '.mjs')):
                finding = Finding(index, 'hidden-file', file.path, 0, '{}: hidden-file: {}: new file with a dot-name and a script suffix'.format(commit.hash, path))
                findings.append(finding)
                items.append((finding, '', file.aliases))
    cached_index = -1
    reachable = set()
    for item, normalized, aliases in items:
        for later in commits[item.commit_index + 1:]:
            matches = [file for file in later.files if file.readable and
                       (file.path == item.path or file.path in aliases or item.path in file.aliases or
                        any(alias in file.aliases for alias in aliases)) and
                       (file.deleted if item.kind == 'hidden-file' else
                        any(_normal(value) == normalized for value in file.removed) and
                        not any(_normal(value) == normalized for _, value in file.added))]
            if matches:
                if item.commit_index != cached_index:
                    cached_index = item.commit_index
                    reachable = descendants(commits[cached_index].hash)
                if later.hash not in reachable:
                    continue
                location = _display(item.path) + (':' + str(item.line) if item.kind != 'hidden-file' else '')
                certain = not aliases and any(file.path == item.path and not file.aliases for file in matches)
                removal = 'was removed' if certain else 'may have been removed'
                text = '{}: transient: {} {} {} again in {}'.format(commits[item.commit_index].hash, item.kind, location, removal, later.hash)
                findings.append(Finding(item.commit_index, 'transient', item.path, item.line, text))
                break
    return sorted(findings, key=lambda item: (item.commit_index, ORDER.index(item.kind), item.path, item.line, item.text))
