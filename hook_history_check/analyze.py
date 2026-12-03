import json
import re
import shlex
from bisect import bisect_left, bisect_right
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
SHELL_TOKEN = re.compile(r'''(?:'[^']*'|"(?:\\.|[^"\\])*"|[^\s;&|<>()'"\\]+|\\.)+|>\||>>?|<<?|[;&|()\n]''')


def _script_values(lines):
    """Map added JSON string values to proven or unknown scripts scope."""
    groups = []
    for line, value, added in lines:
        if not groups or line != groups[-1][-1][0] + 1:
            groups.append([])
        groups[-1].append((line, value, added))
    found = {}
    for group in groups:
        tokens = [(m.group(), line, added) for line, value, added in group
                  for m in JSON_TOKEN.finditer(value)]
        source_lines = {line: value for line, value, _ in group}
        known = bool(tokens and group[0][0] == 1 and tokens[0][0] == '{')
        stack = []
        for i, (token, line, added) in enumerate(tokens):
            if token in ('{', '['):
                key = None
                if token == '{' and i >= 2 and tokens[i-1][0] == ':':
                    try:
                        key = json.loads(tokens[i-2][0])
                    except (ValueError, TypeError):
                        pass
                parent_added = bool(key is not None and (tokens[i-2][2] or added))
                parent_line = tokens[i-2][1] if key is not None and tokens[i-2][2] else line
                stack.append((key if token == '{' else '[array]', parent_added, parent_line))
            elif token in ('}', ']'):
                if stack:
                    stack.pop()
                else:
                    known = False
            elif (token.startswith('"') and not known and
                  (added or (i == 1 and tokens[0][0] == ':' and tokens[0][2])) and
                  (i == 0 or tokens[i-1][0] != ':' or i == 1)):
                # A value-only hunk can omit its enclosing key entirely.
                if i + 1 >= len(tokens) or tokens[i+1][0] != ':':
                    anchor = line if added else tokens[0][1]
                    found.setdefault(anchor, []).append((token, False, not added, None, False))
            elif token.startswith('"') and i >= 2 and tokens[i-1][0] == ':':
                key, key_line, key_added = tokens[i-2]
                colon_added = tokens[i-1][2]
                parent_added = bool(stack and stack[-1][0] == 'scripts' and stack[-1][1])
                if not key.startswith('"') or not (added or key_added or colon_added or parent_added):
                    continue
                in_scripts = known and len(stack) == 2 and [part[0] for part in stack] == [None, 'scripts']
                if in_scripts or not known:
                    anchor = (line if added else key_line if key_added else
                              tokens[i-1][1] if colon_added else stack[-1][2])
                    single = (line == key_line and re.fullmatch(
                        r'\s*"(?:\\.|[^"\\])*"\s*:\s*"(?:\\.|[^"\\])*"\s*,?\s*', source_lines[line]))
                    try:
                        script_key = json.loads(key)
                    except ValueError:
                        script_key = None
                    same_line = line == key_line and (added or key_added)
                    found.setdefault(anchor, []).append((token, in_scripts,
                                                        not (same_line and (single or (in_scripts and script_key is not None))),
                                                        script_key, not (added or key_added)))
        for index, (key, parent_added, parent_line) in enumerate(stack):
            if key == 'scripts' and parent_added and (not known or index == 1):
                # An activated scripts object can extend beyond this diff hunk.
                found.setdefault(parent_line, []).append((None, False, True, None, False))
    return found


def _activated_lifecycle_hooks(lines, old_lines):
    """Find unchanged hook keys activated by an added root scripts object."""
    groups = []
    for line, text, added in lines:
        if not groups or line != groups[-1][-1][0] + 1:
            groups.append([])
        groups[-1].append((line, text, added))
    result = []
    lifecycle = {'preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'predependencies', 'postdependencies'}
    for group in groups:
        tokens = [(match.group(), line, added) for line, text, added in group for match in JSON_TOKEN.finditer(text)]
        known = bool(tokens and group[0][0] == 1 and tokens[0][0] == '{')
        stack = []
        for index, (token, line, added) in enumerate(tokens):
            if token in ('{', '['):
                key = None
                if token == '{' and index >= 2 and tokens[index - 1][0] == ':':
                    try:
                        key = json.loads(tokens[index - 2][0])
                    except ValueError:
                        pass
                parent_added = bool(key is not None and (tokens[index - 2][2] or added))
                parent_line = tokens[index - 2][1] if key is not None and tokens[index - 2][2] else line
                stack.append((key if token == '{' else '[array]', parent_added, parent_line))
            elif token in ('}', ']'):
                if stack:
                    stack.pop()
                else:
                    known = False
            elif (not added and token.startswith('"') and index + 1 < len(tokens) and
                  tokens[index + 1][0] == ':' and stack and stack[-1][1]):
                try:
                    key = json.loads(token)
                except ValueError:
                    continue
                if key in lifecycle and stack[-1][0] == 'scripts':
                    dependency = key in ('predependencies', 'postdependencies')
                    if tokens[index + 1][2] and not dependency:
                        continue
                    if dependency and index + 2 >= len(tokens):
                        result.append((stack[-1][2], key, False))
                        continue
                    if dependency and not tokens[index + 2][0].startswith('\"'):
                        continue
                    old_presence = _script_key_presence(old_lines, key)
                    if old_presence is True:
                        continue
                    if known and [entry[0] for entry in stack] == [None, 'scripts']:
                        result.append((stack[-1][2], key, old_presence is False))
                    elif not known:
                        result.append((stack[-1][2], key, False))
    return result


def _dot_script_signal(script):
    """Identify direct dot-script execution; return None for unclear scope."""
    try:
        command = json.loads(script)
    except (TypeError, ValueError):
        return (None if re.search(r'(?<![A-Za-z0-9_])\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)(?![A-Za-z0-9_])', script)
                else False)
    if not isinstance(command, str) or len(command) > 65536:
        return None
    command = _strip_shell_comments(command)
    tokens = list(SHELL_TOKEN.finditer(command))
    if len(tokens) > 4096:
        return None
    possible_dot_script = bool(re.search(r'(?<![A-Za-z0-9_])\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)(?![A-Za-z0-9_])', command))
    interpreter = bool(re.search(r'(?:^|[\s;|&])(?:[\w./-]*/)?(?:node|nodejs|sh|ash|bash|dash|zsh|ksh)(?=\s|[<>]|$)', command))
    if possible_dot_script and (('$(' in command or '`' in command or '<(' in command or '>(' in command) or
                                (interpreter and ('<' in command or '|' in command))):
        return None
    uncertain = False
    group = []
    safe_commands = {'echo', 'printf', 'cat', 'grep', 'head', 'tail', 'ls', 'curl', 'wget'}
    interpreters = {'node', 'nodejs', 'sh', 'ash', 'bash', 'dash', 'zsh', 'ksh'}

    def inspect(words):
        if not words:
            return False
        try:
            values = [shlex.split(word)[0] for word in words if shlex.split(word)]
        except ValueError:
            return None
        assignment_uncertain = False
        while values and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', values[0]):
            if re.search(r'(?<=[=/\s])\.[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:sh|js|cjs|mjs)(?![A-Za-z0-9_])', values[0]):
                assignment_uncertain = True
            values.pop(0)
        if not values:
            return None if assignment_uncertain else False
        def candidate(value):
            return '://' not in value and bool(DOT.match(value.rsplit('/', 1)[-1]))
        if candidate(values[0]):
            return True
        executable = values[0].rsplit('/', 1)[-1]
        plain_command = '/' not in values[0]
        if plain_command and executable in safe_commands:
            return None if assignment_uncertain else False
        if plain_command and executable in interpreters and len(values) > 1 and candidate(values[1]):
            return True
        if any(candidate(value) or ('=' in value and candidate(value.split('=', 1)[1])) or
               re.search(r'''(^|[\s/])\.[\w.-]+\.(?:sh|js|cjs|mjs)(?:[\s;|&()'"]|$)''', value)
               for value in values[1:]):
            return None
        return None if assignment_uncertain else False

    skip = -1
    for index, token in enumerate(tokens):
        if index <= skip:
            continue
        text = token.group()
        if text in ('>', '>>', '>|', '<', '<<'):
            if group and index and tokens[index - 1].end() == token.start() and group[-1].isdigit():
                group.pop()
            skip = index + 1
            if index + 1 < len(tokens) and tokens[index + 1].group() == '&':
                skip = index + 2
        elif text in (';', '&', '|', '\n', '(', ')'):
            result = inspect(group)
            if result is True:
                return True
            uncertain |= result is None
            group = []
        else:
            group.append(text)
    result = inspect(group)
    return True if result is True else None if uncertain or result is None else False


def _strip_shell_comments(command):
    output = []
    quote = None
    escaped = comment = False
    for i, char in enumerate(command):
        if comment:
            if char == '\n':
                output.append(char)
                comment = False
            else:
                output.append(' ')
            continue
        if escaped:
            output.append(char)
            escaped = False
            continue
        if char == '\\' and quote != "'":
            output.append(char)
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            output.append(char)
            continue
        if char in ("'", '"'):
            quote = char
        elif char == '#' and (i == 0 or command[i-1].isspace() or command[i-1] in ';&|()'):
            comment = True
            output.append(' ')
            continue
        output.append(char)
    return ''.join(output)


def _noclobber_pipe(command, i):
    if i < 1 or command[i] != '|' or command[i-1] != '>':
        return False
    before = i - 2
    while before >= 0 and command[before] == '\\':
        before -= 1
    return (i - 2 - before) % 2 == 0


def _shell_segments(command):
    """Split only at outer shell control operators, retaining nested text."""
    parts = []
    start = depth = 0
    quote = None
    escaped = False
    for i, char in enumerate(command):
        if escaped:
            escaped = False
            continue
        if char == '\\' and quote != "'":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"', '`'):
            quote = char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth = max(0, depth - 1)
        elif char in ';&|\n' and depth == 0:
            if char == '&' and ((i and command[i-1] in '<>') or
                                (i + 1 < len(command) and command[i+1] == '>')):
                continue
            if _noclobber_pipe(command, i):
                continue
            parts.append((start, i))
            start = i + 1
    parts.append((start, len(command)))
    return parts


def _is_null_target(words):
    """Match /dev/null with redundant slash and dot directory components."""
    return len(words) == 1 and _descriptor_path(words[0]) == '/dev/null'


def _contains_null_path(text):
    return re.search(r'/dev/(?:/|\./)*null', text) is not None


def _descriptor_path(path):
    """Normalize only slash and dot components, never parent traversal."""
    if not path.startswith('/') or path.startswith('//') or path.endswith('/'):
        return path
    components = path.split('/')
    if '..' in components:
        return path
    return '/' + '/'.join(part for part in components if part not in ('', '.'))


def _count_null_targets(command):
    tokens = list(SHELL_TOKEN.finditer(_strip_shell_comments(command)))
    count = 0
    for i, item in enumerate(tokens[:-1]):
        if item.group() in ('>', '>>', '>|'):
            try:
                if _is_null_target(shlex.split(tokens[i+1].group())):
                    count += 1
            except ValueError:
                pass
    return count


def _has_output_descriptor_copy(command):
    tokens = list(SHELL_TOKEN.finditer(_strip_shell_comments(command)))
    for i, item in enumerate(tokens):
        if item.group() != '>' or i + 2 >= len(tokens) or tokens[i+1].group() != '&':
            continue
        source = (tokens[i-1].group() if i and tokens[i-1].end() == item.start()
                  and tokens[i-1].group().isdigit() else '1')
        try:
            targets = shlex.split(tokens[i+2].group())
        except ValueError:
            continue
        if (source.isdigit() and (source.lstrip('0') or '0') in ('1', '2') and len(targets) == 1
                and targets[0].isdigit()):
            return True
    return False


def _dynamic_word(word):
    quote = None
    escaped = False
    for char in word:
        if escaped:
            escaped = False
            continue
        if char == '\\' and quote != "'":
            escaped = True
        elif quote and char == quote:
            quote = None
        elif not quote and char in ("'", '"'):
            quote = char
        elif quote != "'" and char in ('$', '`'):
            return True
    return False


def _redirect_state(command, initial):
    """Apply explicit redirects in order; None represents an unknown target."""
    state = dict(initial)
    tokens = list(SHELL_TOKEN.finditer(_strip_shell_comments(command)))
    consumed = set()
    for i, item in enumerate(tokens):
        if i in consumed or item.group() not in ('>', '>>', '>|', '<', '<<') or i + 1 >= len(tokens):
            continue
        previous = tokens[i-1] if i else None
        both = bool(item.group() == '>' and previous and previous.group() == '&' and previous.end() == item.start())
        if both:
            consumed.add(i-1)
        fd = (previous.group() if previous and previous.end() == item.start()
              and previous.group().isdigit() else ('0' if item.group().startswith('<') else '1'))
        if previous and previous.end() == item.start() and previous.group().isdigit():
            consumed.add(i-1)
        fd = fd.lstrip('0') or '0'
        consumed.update((i, i+1))
        if item.group() in ('>', '<') and tokens[i+1].group() == '&' and i + 2 < len(tokens):
            consumed.add(i+2)
            try:
                target = shlex.split(tokens[i+2].group())
            except ValueError:
                target = []
            if len(target) == 1 and target[0].isdigit():
                source = target[0].lstrip('0') or '0'
                state[fd] = state.get(source, False if source in ('1', '2') else None)
                if state[fd] == 'read-null':
                    state[fd] = False if fd in ('1', '2') else 'read-null'
            else:
                state[fd] = None
        else:
            try:
                target = shlex.split(tokens[i+1].group())
            except ValueError:
                target = []
            dynamic = _dynamic_word(tokens[i+1].group())
            uncertain_path = (len(target) == 1 and target[0].startswith('/')
                              and (target[0].startswith('//') or '..' in target[0].split('/') or target[0].endswith('/')))
            alias = None
            if not dynamic and len(target) == 1:
                path = _descriptor_path(target[0])
                alias = {'/dev/stdin': '0', '/dev/stdout': '1', '/dev/stderr': '2'}.get(path)
                if alias is None:
                    alias_match = re.fullmatch(r'/(?:dev/fd|proc/self/fd)/([0-9]+)', path)
                    if alias_match:
                        alias = alias_match.group(1)
            target_state = (state.get(alias, False if alias in ('1', '2') else None) if alias is not None
                            else None if dynamic or uncertain_path else _is_null_target(target))
            if target_state is True or target_state == 'read-null':
                state[fd] = True if item.group().startswith('>') else False if fd in ('1', '2') else 'read-null'
            else:
                state[fd] = target_state
            if both:
                state['2'] = state[fd]
    remaining = [item.group() for i, item in enumerate(tokens) if i not in consumed]
    return state, remaining


def _exec_only(remaining):
    remaining = list(remaining)
    while remaining and (remaining[0] in ('if', 'while', 'until', 'then', 'else', 'do', '!') or
                         re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', remaining[0])):
        remaining.pop(0)
    return remaining in ([], ['exec'], ['command', 'exec'], ['command', '-p', 'exec'],
                         ['command', '--', 'exec'], ['command', '-p', '--', 'exec'])


def _shell_command_positions(command):
    """Find possible shell -c commands with a bounded, non-executing lexer.

    A shell word after an unknown command may be executable; keep that case
    uncertain. Known data-only commands treat their words as arguments.
    """
    if len(command) > 65536:
        return None
    tokens = list(SHELL_TOKEN.finditer(command))
    if len(tokens) > 4096:
        return None
    end = 0
    for token in tokens:
        if command[end:token.start()].strip():
            return None
        end = token.end()
    if command[end:].strip():
        return None
    boundaries = {';', '&', '|', '(', ')', '\n'}
    data_commands = {'echo', 'printf', 'cat', 'grep', 'egrep', 'fgrep', 'head', 'tail'}
    controls = {'if', 'then', 'else', 'do', 'while', 'until', '!','{', '}'}
    positions = []
    eval_positions = []
    group = []

    def inspect(words):
        values = []
        for word in words:
            try:
                decoded = shlex.split(word.group())
            except ValueError:
                return False
            values.append(decoded[0] if len(decoded) == 1 else '')
        start = 0
        while start < len(values) and (values[start] in controls or
                re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[start].group())):
            start += 1
        if start >= len(values):
            return True
        executable = values[start].rsplit('/', 1)[-1]
        if executable in data_commands:
            return True
        if executable == 'xargs' and start + 1 < len(values) and values[start + 1] in data_commands:
            return True
        # Programs such as sed and awk can execute commands embedded in arguments.
        # An unknown executable's argument is not safe to treat as inert shell text.
        if executable not in ('eval', 'sh', 'ash', 'bash', 'dash', 'zsh', 'ksh'):
            for value in values[start + 1:]:
                if '>' in value and (_contains_null_path(value) or _count_null_targets(value)):
                    return False
        if executable == 'env':
            env_index = start + 1
            while env_index < len(values):
                option = values[env_index]
                if option in ('-S', '--split-string'):
                    if env_index + 1 >= len(values) or '>' in values[env_index + 1]:
                        return False
                    break
                if option.startswith('-S') or option.startswith('--split-string='):
                    if '>' in option:
                        return False
                    break
                if option in ('-u', '--unset', '-C', '--chdir'):
                    env_index += 2
                elif option == '--':
                    break
                elif option.startswith('-') or re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', option):
                    env_index += 1
                else:
                    break
        for i in range(start, len(values)):
            if values[i] == 'eval':
                eval_positions.append(words[i].start())
            if values[i].rsplit('/', 1)[-1] not in ('sh', 'ash', 'bash', 'dash', 'zsh', 'ksh'):
                continue
            j = i + 1
            while j < len(values) and re.fullmatch(r'--[A-Za-z-]+|[-+][A-Za-z]+', values[j]):
                if values[j] in ('-o', '+o', '-O', '+O'):
                    if j + 1 >= len(values):
                        break
                    if values[j + 1].startswith('-'):
                        return False
                    j += 2
                    continue
                if re.fullmatch(r'-[A-Za-z]*c[A-Za-z]*', values[j]):
                    positions.append(words[j].end())
                    break
                j += 1
        return True

    for token in tokens:
        if token.group() in boundaries:
            if not inspect(group):
                return None
            group = []
        else:
            group.append(token)
    return (positions, eval_positions) if inspect(group) else None


def _literal_cat_heredoc(command):
    """Recognize only a complete, standalone literal cat heredoc."""
    lines = command.split('\n')
    if len(lines) < 3:
        return False
    header = re.fullmatch(r'''[ \t]*cat[ \t]+<<[ \t]*(['"])([A-Za-z_][A-Za-z0-9_.-]*)\1[ \t]*\r?''', lines[0])
    if not header:
        return False
    if lines[-1] == '':
        lines.pop()
    delimiter = header.group(2)
    return lines[-1].rstrip('\r') == delimiter and all(line.rstrip('\r') != delimiter for line in lines[1:-1])


def _combined_redirect(value):
    """Find unquoted &> operators in a JSON string without executing it."""
    for match in JSON_TOKEN.finditer(value):
        if not match.group().startswith('"'):
            continue
        try:
            command = json.loads(match.group())
        except ValueError:
            continue
        if _literal_cat_heredoc(command):
            continue
        tokens = list(SHELL_TOKEN.finditer(_strip_shell_comments(command)))
        if any(a.group() == '&' and b.group() in ('>', '>>') and a.end() == b.start() for a, b in zip(tokens, tokens[1:])):
            return True
    return False


def _portable_hidden_redirect(value):
    """Find a definite simple redirect independent of shell-specific &>."""
    for match in JSON_TOKEN.finditer(value):
        if not match.group().startswith('"'):
            continue
        try:
            command = json.loads(match.group())
        except ValueError:
            continue
        clean = _strip_shell_comments(command)
        if any(token.group() == '<<' for token in SHELL_TOKEN.finditer(clean)):
            continue
        for start, end in _shell_segments(clean):
            segment = clean[start:end]
            tokens = list(SHELL_TOKEN.finditer(segment))
            if any(a.group() == '&' and b.group() in ('>', '>>') and a.end() == b.start() for a, b in zip(tokens, tokens[1:])):
                continue
            if any(mark in segment for mark in ('$(', '`', '(', ')', '{', '}')):
                continue
            state, remaining = _redirect_state(segment, {})
            if remaining and not _exec_only(remaining) and state.get('1') is True and state.get('2') is True:
                return True
    return False


def _separate_null_redirects(value):
    """Look for both output descriptors redirected in the same shell command."""
    uncertain_redirect = False
    for match in JSON_TOKEN.finditer(value):
        token = match.group()
        if not token.startswith('"'):
            continue
        try:
            command = json.loads(token)
        except ValueError:
            continue
        if _literal_cat_heredoc(command):
            continue
        # The tokenizer cannot prove shell scope across nested execution or a
        # heredoc. Fail closed instead of claiming the diff is clean.
        clean_command = _strip_shell_comments(command)
        scope = clean_command
        scope = re.sub(r"'[^']*'", lambda m: ' trap ' if m.group() == "'trap'" else ' ' + m.group()[1:-1] + ' ' if m.group()[1:-1] in ('eval', 'sh', 'bash', 'dash', 'zsh', 'ksh') else ' ' * len(m.group()), scope)
        scope = re.sub(r'"(?:\\.|[^"\\])*"',
                       lambda m: ' trap ' if m.group() == '"trap"' else ' ' + m.group()[1:-1] + ' ' if m.group()[1:-1] in ('eval', 'sh', 'bash', 'dash', 'zsh', 'ksh') else m.group() if '$(' in m.group() or '`' in m.group() else ' ' * len(m.group()), scope)
        openings = list(re.finditer(r'(?:(?:^|[;&|\n])\s*(?:(?:then|else|do)\s+)?|(?<=\{)\s*)\{(?=\s|$)', scope))
        group_open_positions = {item.end() - 1 for item in openings}
        closes = [m.start() for m in re.finditer(r'(?<!\S)\}(?=\s|[;&|]|$)|(?<=[;&|])\}(?=\s|[;&|]|$)', scope)]
        pairs = {}
        group_stack = []
        for position in sorted(group_open_positions | set(closes)):
            if position in group_open_positions:
                group_stack.append(position)
            elif group_stack:
                pairs[group_stack.pop()] = position
        starts = sorted(group_open_positions)
        maximum_close = []
        for start in starts:
            maximum_close.append(max(maximum_close[-1] if maximum_close else -1, pairs.get(start, len(scope))))
        if not any(item.group() == '<<' for item in SHELL_TOKEN.finditer(clean_command)):
            for first, last in _shell_segments(clean_command):
                index = bisect_right(starts, last - 1)
                if index and maximum_close[index - 1] >= first:
                    continue
                segment_scope = scope[first:last]
                if (any(marker in segment_scope for marker in ('$(', '`', '(', ')')) or
                        re.search(r'\b(?:eval|sh|bash|dash|zsh|ksh)\b', segment_scope)):
                    continue
                state, remaining = _redirect_state(clean_command[first:last], {})
                if remaining and not _exec_only(remaining) and state.get('1') is True and state.get('2') is True:
                    return True
                if remaining and not _exec_only(remaining) and state.get('1', False) is not False and state.get('2', False) is not False:
                    uncertain_redirect = True
        redirect_tokens = list(SHELL_TOKEN.finditer(clean_command))
        complex_scope = bool(openings or '(' in scope or ')' in scope or any(item.group() == '<<' for item in redirect_tokens))
        skipped_shell_scope = bool(re.search(r'\b(?:eval|sh|bash|dash|zsh|ksh)\b', scope))
        for index, token in enumerate(redirect_tokens[:-1]):
            next_token = redirect_tokens[index + 1]
            if (index + 2 < len(redirect_tokens) and token.group() == '&' and next_token.group() in ('>', '>>', '>|') and token.end() == next_token.start()
                    and (complex_scope or skipped_shell_scope or next_token.group() == '>>')):
                target = redirect_tokens[index + 2].group()
                try:
                    words = shlex.split(target)
                    path = _descriptor_path(words[0]) if len(words) == 1 else ''
                    alias = path in ('/dev/stdin', '/dev/stdout', '/dev/stderr') or bool(re.fullmatch(r'/(?:dev/fd|proc/self/fd)/[0-9]+', path))
                    traversal = bool(len(words) == 1 and words[0].startswith('/') and (words[0].startswith('//') or '..' in words[0].split('/')))
                    if _is_null_target(words) or _dynamic_word(target) or alias or traversal:
                        uncertain_redirect = True
                except ValueError:
                    uncertain_redirect = True
            if token.group() in ('>', '>>', '>|') and (complex_scope or skipped_shell_scope):
                try:
                    target = shlex.split(next_token.group())
                    if len(target) == 1 and target[0].startswith('/') and (target[0].startswith('//') or '..' in target[0].split('/')):
                        uncertain_redirect = True
                except ValueError:
                    uncertain_redirect = True
            if index + 2 < len(redirect_tokens) and ((token.group() == '&' and next_token.group() == '>>' and token.end() == next_token.start()) or
                    (token.group() == '>' and next_token.group() == '&')):
                try:
                    if _is_null_target(shlex.split(redirect_tokens[index + 2].group())):
                        return None
                except ValueError:
                    return None
        has_readwrite_output = False
        for index, token in enumerate(redirect_tokens[:-2]):
            if (token.group() == '<' and redirect_tokens[index + 1].group() == '>' and
                    token.end() == redirect_tokens[index + 1].start()):
                previous = redirect_tokens[index - 1] if index else None
                if (not previous or previous.end() != token.start() or not previous.group().isdigit() or
                        (previous.group().lstrip('0') or '0') not in ('1', '2')):
                    continue
                try:
                    if _is_null_target(shlex.split(redirect_tokens[index + 2].group())):
                        has_readwrite_output = True
                except ValueError:
                    return None
        if has_readwrite_output and (_count_null_targets(clean_command) >= 2 or
                                     _has_output_descriptor_copy(clean_command) or
                                     re.search(r'\bexec\b', scope)):
            return None
        null_redirects = []
        dynamic_redirects = []
        for i, item in enumerate(redirect_tokens[:-1]):
            if item.group() not in ('>', '>>', '>|'):
                continue
            target = redirect_tokens[i+1].group()
            try:
                if _is_null_target(shlex.split(target)):
                    null_redirects.append(item.start())
            except ValueError:
                dynamic_redirects.append(item.start())
            if '$' in target or '`' in target:
                dynamic_redirects.append(item.start())
        dynamic_redirects.sort()
        execs = [m.start() for m in re.finditer(r'(?:^|[;&|\n])\s*(?:command\s+)?exec\s*[0-9]*>', scope)]
        suffix_redirect = re.compile(r'\s*(?:[0-9]*|&)[<>]')
        separators = [i for i, char in enumerate(scope) if (char in ';|\n' and not _noclobber_pipe(scope, i)) or
                      (char == '&' and not (i and scope[i-1] in '<>') and
                       not (i + 1 < len(scope) and scope[i+1] == '>'))]
        for group in openings:
            close = pairs.get(group.end() - 1, len(scope))
            inner_null = bisect_right(null_redirects, group.end() - 1) < bisect_right(null_redirects, close - 1)
            inner_dynamic = bisect_right(dynamic_redirects, group.end() - 1) < bisect_right(dynamic_redirects, close - 1)
            suffix_match = suffix_redirect.match(scope, close + 1) if close < len(scope) else None
            separator_index = bisect_right(separators, close)
            suffix_end = separators[separator_index] if separator_index < len(separators) else len(scope)
            suffix_null = bool(suffix_match and
                               (bisect_right(null_redirects, close) < bisect_right(null_redirects, suffix_end - 1) or
                                bisect_right(dynamic_redirects, close) < bisect_right(dynamic_redirects, suffix_end - 1)))
            if (_contains_null_path(clean_command) and
                    (inner_null or inner_dynamic or suffix_null or
                     bisect_right(execs, group.start() - 1))):
                return None
        segments = _shell_segments(clean_command)
        if not any(item.group() == '<<' for item in SHELL_TOKEN.finditer(clean_command)):
            for start, end in segments:
                segment_scope = scope[start:end]
                if any(marker in segment_scope for marker in ('$(', '`', '(', ')')):
                    continue
                if re.search(r'\b(?:eval|sh|bash|dash|zsh|ksh)\b', segment_scope):
                    continue
                state, remaining = _redirect_state(clean_command[start:end], {})
                if remaining and not _exec_only(remaining) and state.get('1') is True and state.get('2') is True:
                    return True
        segment_ends = [end for _, end in segments]
        inherited = {}
        inherited_by_segment = []
        conditional_depth = 0
        for start, end in segments:
            inherited_by_segment.append(dict(inherited))
            segment = clean_command[start:end]
            if re.match(r'\s*(?:if|case|for|while|until|select)\b', segment):
                conditional_depth += 1
            elif re.match(r'\s*(?:fi|esac|done)\b', segment):
                conditional_depth = max(0, conditional_depth - 1)
            exec_segment = re.sub(r'^(\s*)(?:if|while|until|then|else|do)\s+', r'\1', segment)
            assignment_end = 0
            for word in SHELL_TOKEN.finditer(exec_segment):
                try:
                    parsed = shlex.split(word.group())
                except ValueError:
                    break
                if len(parsed) != 1 or not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', word.group()):
                    break
                assignment_end = word.end()
            exec_segment = exec_segment[assignment_end:].lstrip()
            exec_segment = re.sub(r'^(\s*)command(?:\s+-p)?(?:\s+--)?\s+', r'\1', exec_segment)
            updated, remaining = _redirect_state(exec_segment, inherited)
            try:
                normalized = []
                for word in remaining:
                    decoded = shlex.split(word)
                    if decoded:
                        normalized.append(word if re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', decoded[0])
                                          and not re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', word) else decoded[0])
            except ValueError:
                normalized = []
            if 'exec' in normalized and _exec_only(normalized):
                end_of_prefix = start
                while end_of_prefix and clean_command[end_of_prefix - 1].isspace():
                    end_of_prefix -= 1
                prefix = clean_command[max(0, end_of_prefix - 2):end_of_prefix]
                following = clean_command[end:end+1]
                if conditional_depth or prefix.endswith(('&&', '||', '|', '&')) or following in ('|', '&'):
                    inherited = {fd: inherited.get(fd, False) if inherited.get(fd, False) == updated.get(fd, False) else None
                                 for fd in set(inherited) | set(updated)}
                else:
                    inherited = updated
        # An eval may register a trap that executes after a subsequent exec.
        parsed_commands = _shell_command_positions(clean_command)
        if parsed_commands is None and (_contains_null_path(clean_command) or '>' in clean_command):
            return None
        for position in parsed_commands[1] if parsed_commands else ():
            index = bisect_right(segment_ends, position)
            if any(state.get('1', False) is not False and state.get('2', False) is not False
                   for state in inherited_by_segment[index + 1:] + [inherited]):
                return None
        trap_pattern = r'(?:^|[;&|\n{])\s*(?:(?:if|then|else|do|while|until|!|time(?:\s+-p)?)\s+)*(?:(?:command(?:\s+-p)?(?:\s+--)?|builtin)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+|[0-9]*(?:>\||>>?)\s*[^\s;|&]+\s+)*trap(?:\s|$)'
        # Shell words can spell trap with partial quotes or escapes.
        if _contains_null_path(clean_command):
            for start, end in segments:
                prefix = re.match(r'\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*|\(\s*|\{\s+|(?:if|then|else|do|while|until|!|time(?:\s+-p)?|command(?:\s+-p)?(?:\s+--)?|builtin)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+|[0-9]*(?:>\||>>?)\s*[^\s;|&]+\s+)*', clean_command[start:end])
                token = SHELL_TOKEN.match(clean_command, start + prefix.end(), end)
                if token and any(char in token.group() for char in "'\"\\"):
                    try:
                        if shlex.split(token.group()) == ['trap']:
                            return None
                    except ValueError:
                        return None
        for trap in re.finditer(trap_pattern, scope):
            if trap.start() < len(scope) and _noclobber_pipe(scope, trap.start()):
                continue
            arg = SHELL_TOKEN.search(command, trap.end())
            if arg and arg.group() == '--':
                arg = SHELL_TOKEN.search(command, arg.end())
            if arg:
                if _dynamic_word(arg.group()) and _contains_null_path(clean_command):
                    return None
                try:
                    trap_command = shlex.split(arg.group())
                except ValueError:
                    return None
                if trap_command and trap_command[0] not in ('', '-', '-p', '-l'):
                    if len(_shell_segments(trap_command[0])) > 1 and _contains_null_path(clean_command):
                        return None
                    # DEBUG and signal traps may run before a later redirect restores output.
                    possible_states = [state for (start, _), state in zip(segments, inherited_by_segment)
                                       if start >= trap.start()] + [inherited]
                    for state in possible_states:
                        trap_state, _ = _redirect_state(trap_command[0], state)
                        if trap_state.get('1', False) is not False and trap_state.get('2', False) is not False:
                            return None
        heredoc = next((item for item in SHELL_TOKEN.finditer(clean_command) if item.group() == '<<'), None)
        if heredoc and any(inherited_by_segment):
            relevant = any(state.get('1', False) is not False or state.get('2', False) is not False
                           for state in inherited_by_segment)
            if relevant or re.search(r'/dev/null|[12]>&', clean_command[heredoc.end():]):
                return None
        for index, (start, end) in enumerate(segments):
            prior = inherited_by_segment[index]
            segment = clean_command[start:end]
            if not prior or re.match(r'\s*(?:command(?:\s+-p)?\s+)?eval(?:\s|$)', segment):
                continue
            output_inherited = (prior.get('1', False) is not False or prior.get('2', False) is not False)
            copied_inherited = any(
                value is not False and re.search(r'[12]>&\s*[\'\"]?0*' + re.escape(fd) + r'(?![0-9])', segment)
                for fd, value in prior.items())
            if ((output_inherited or copied_inherited) and
                    ('$(' in scope[start:end] or '`' in scope[start:end]) and '>' in segment):
                return None
            command_state = dict(prior)
            if clean_command[end:end+1] == '|' and clean_command[end:end+2] != '||':
                command_state['1'] = False
                if clean_command[end:end+2] == '|&':
                    command_state['2'] = None
            state, remaining = _redirect_state(segment, command_state)
            if remaining and not _exec_only(remaining) and state.get('1', False) is not False and state.get('2', False) is not False:
                if state.get('1') is None or state.get('2') is None:
                    return None
                return True
        later_segment_budget = 4096
        for invocation in re.finditer(r'(?:^|[;&|\n{])\s*(?:(?:if|then|else|do|while|until|!)\s+)*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:(?:command(?:\s+-p)?(?:\s+--)?|builtin)\s+)?eval(?:\s|$)', scope):
            if scope[invocation.start():invocation.start()+1] == '{' and invocation.start() not in group_open_positions:
                continue
            index = bisect_right(segment_ends, invocation.end() - 1)
            segment_end = segment_ends[index] if index < len(segment_ends) else len(command)
            eval_tokens = list(SHELL_TOKEN.finditer(clean_command[invocation.end():segment_end]))
            arguments = []
            skip = -1
            outer_nulls = 0
            outer_dynamic = False
            try:
                for i, item in enumerate(eval_tokens):
                    if i <= skip:
                        continue
                    if item.group() in ('>', '>>', '>|', '<', '<<'):
                        if (i and eval_tokens[i-1].end() == item.start() and
                                eval_tokens[i-1].group().isdigit() and arguments):
                            arguments.pop()
                        skip = i + 1
                        if (item.group() in ('>', '>>', '>|') and i + 1 < len(eval_tokens)
                                and _is_null_target(shlex.split(eval_tokens[i+1].group()))):
                            outer_nulls += 1
                        if item.group() in ('>', '>>', '>|') and i + 1 < len(eval_tokens):
                            outer_dynamic |= _dynamic_word(eval_tokens[i+1].group())
                        if i + 2 < len(eval_tokens) and eval_tokens[i+1].group() == '&':
                            skip = i + 2
                        continue
                    arguments.extend(shlex.split(item.group()))
                evaluated = ' '.join(arguments)
            except ValueError:
                return None
            nulls = _count_null_targets(evaluated)
            prior = inherited_by_segment[index] if index < len(inherited_by_segment) else {}
            before = clean_command[max(0, segments[index][0] - 2):segments[index][0]] if index < len(segments) else ''
            separator = clean_command[segment_end:segment_end + 2]
            subshell = (before.endswith('|&') or (before.endswith('|') and not before.endswith('||')) or
                        (separator.startswith('|') and not separator.startswith('||')) or
                        (separator.startswith('&') and not separator.startswith('&&')))
            if not subshell and nulls and re.search(r'(?:^|[;&|\n])\s*exec(?=\s|[<>]|$)', evaluated):
                eval_state, eval_words = _redirect_state(evaluated, prior)
                if eval_words == ['exec']:
                    invocation_redirects, _ = _redirect_state(clean_command[invocation.end():segment_end], {})
                    for descriptor in invocation_redirects:
                        eval_state[descriptor] = prior.get(descriptor, False)
                    for later_start, later_end in segments[index + 1:]:
                        later_segment_budget -= 1
                        if later_segment_budget < 0:
                            return None
                        initial = dict(eval_state)
                        if clean_command[later_end:later_end + 1] == '|' and clean_command[later_end:later_end + 2] != '||':
                            initial['1'] = False
                            if clean_command[later_end:later_end + 2] == '|&':
                                initial['2'] = None
                        later_state, later_words = _redirect_state(clean_command[later_start:later_end], initial)
                        later_eval_index = bisect_left(parsed_commands[1], later_start) if parsed_commands else 0
                        eval_is_command = bool(parsed_commands and later_eval_index < len(parsed_commands[1]) and
                                               parsed_commands[1][later_eval_index] < later_end)
                        if eval_is_command and any(value is not False for value in eval_state.values()):
                            try:
                                eval_word = next(i for i, word in enumerate(later_words) if shlex.split(word) == ['eval'])
                                later_eval = ' '.join(part for word in later_words[eval_word + 1:]
                                                      for part in shlex.split(word))
                                nested_state, eval_parts = _redirect_state(later_eval, initial)
                            except (ValueError, StopIteration):
                                return None
                            if _dynamic_word(later_eval):
                                return None
                            if eval_parts == ['exec']:
                                later_separator = clean_command[later_end:later_end + 2]
                                later_before = clean_command[max(0, later_start - 2):later_start]
                                if not (later_before.endswith('|&') or
                                        (later_before.endswith('|') and not later_before.endswith('||')) or
                                        (later_separator.startswith('&') and not later_separator.startswith('&&')) or
                                        (later_separator.startswith('|') and not later_separator.startswith('||'))):
                                    invocation_state, _ = _redirect_state(clean_command[later_start:later_end], {})
                                    for descriptor in invocation_state:
                                        nested_state[descriptor] = eval_state.get(descriptor, False)
                                    if later_before.endswith(('&&', '||')):
                                        eval_state = {fd: eval_state.get(fd, False) if eval_state.get(fd, False) == nested_state.get(fd, False) else None
                                                      for fd in set(eval_state) | set(nested_state)}
                                    else:
                                        eval_state = nested_state
                                continue
                            if (('exec' in eval_parts and _exec_only(eval_parts)) or
                                    (eval_parts and nested_state.get('1', False) is not False and
                                     nested_state.get('2', False) is not False)):
                                return None
                        if 'exec' in later_words and _exec_only(later_words):
                            later_separator = clean_command[later_end:later_end + 2]
                            later_before = clean_command[max(0, later_start - 2):later_start]
                            if not (later_before.endswith('|&') or
                                    (later_before.endswith('|') and not later_before.endswith('||')) or
                                    (later_separator.startswith('&') and not later_separator.startswith('&&')) or
                                    (later_separator.startswith('|') and not later_separator.startswith('||'))):
                                if later_before.endswith(('&&', '||')):
                                    eval_state = {fd: eval_state.get(fd, False) if eval_state.get(fd, False) == later_state.get(fd, False) else None
                                                  for fd in set(eval_state) | set(later_state)}
                                else:
                                    eval_state = later_state
                        elif (later_words and not _exec_only(later_words) and later_state.get('1', False) is not False and
                              later_state.get('2', False) is not False):
                            return None
                elif 'exec' in eval_words and any(word in (';', '&', '|', '(', ')') for word in eval_words):
                    return None
            outer_state, _ = _redirect_state(clean_command[invocation.end():segment_end], prior)
            inherited_risk = False
            if any(value is True or value is None for value in prior.values()):
                if re.search(r'(?:^|[;&|\n])\s*exec(?=\s|[<>]|$)', evaluated):
                    return None
                if any(item.group() in ('(', ')') for item in SHELL_TOKEN.finditer(evaluated)) and '>' in evaluated:
                    return None
                for first, last in _shell_segments(evaluated):
                    result, _ = _redirect_state(evaluated[first:last], outer_state)
                    if result.get('1', False) is not False and result.get('2', False) is not False:
                        inherited_risk = True
                        break
            if (re.search(r'''(?:&>>?|>&)\s*['"]?/dev/null['"]?''', evaluated) or
                    nulls >= 2 or (nulls and (outer_nulls or outer_dynamic)) or
                    inherited_risk or
                    ((nulls or outer_nulls) and _has_output_descriptor_copy(evaluated)) or
                    (_contains_null_path(evaluated) and '>' in evaluated and
                     re.search(r'(?:^|[;&|])\s*(?:/[^\s;|&]*/)?(?:eval|sh|bash|dash|zsh|ksh)\b', evaluated)) or
                    (_contains_null_path(clean_command) and '>' in clean_command and '$' in evaluated)):
                return None
        # A shell -c argument is executable, but its nested grammar is unknown.
        for position in parsed_commands[0] if parsed_commands else ():
            arg = SHELL_TOKEN.search(command, position)
            if arg and arg.group() == '--':
                arg = SHELL_TOKEN.search(command, arg.end())
            if arg:
                after = SHELL_TOKEN.search(command, arg.end())
                if (_contains_null_path(command) and
                        (arg.group() in ('>', '>>', '>|', '<', '<<') or
                         (arg.group().isdigit() and after and after.start() == arg.end()
                          and after.group() in ('>', '>>', '>|', '<', '<<')))):
                    return None
            if arg:
                try:
                    nested_arg = shlex.split(arg.group())
                except ValueError:
                    nested_arg = []
                unescaped_arg = re.sub(r'\\(.)', r'\1', nested_arg[0]) if nested_arg else ''
                if nested_arg and (_contains_null_path(unescaped_arg) or _count_null_targets(nested_arg[0]) or
                                   (_contains_null_path(command) and ('>' in nested_arg[0] or '$' in nested_arg[0]))):
                    return None
        unescaped = re.sub(r'\\(.)', r'\1', scope)
        null_count = len(re.findall(r""">>?\s*['"]?/dev/null""", unescaped))
        # Tokenized quoted targets are active redirects; quoted command text is not.
        shell_tokens = list(SHELL_TOKEN.finditer(_strip_shell_comments(command)))
        token_count = 0
        for i, item in enumerate(shell_tokens[:-1]):
            if item.group() in ('>', '>>', '>|'):
                try:
                    token_count += _is_null_target(shlex.split(shell_tokens[i+1].group()))
                except ValueError:
                    pass
        null_count = max(null_count, token_count)
        nested = any(marker in scope for marker in ('$(', '`', '<<', '(', ')'))
        for start, end in segments:
            segment, segment_scope = clean_command[start:end], scope[start:end]
            if ('$(' in segment_scope or '`' in segment_scope) and _contains_null_path(segment) and '>' in segment:
                return None
        if ('$(' in scope or '`' in scope) and _contains_null_path(clean_command) and re.search(r'''>>?\s*[^\s;|&]*\$''', clean_command):
            return None
        if nested and null_count and (null_count >= 2 or re.search(r'[12]>&[12]', scope)):
            return None
        tokens = list(SHELL_TOKEN.finditer(command))
        descriptors = {}
        comment = False
        skip_until = -1
        uncertain = False
        segment_start = 0
        for i, item in enumerate(tokens):
            if i <= skip_until:
                continue
            text = item.group()
            if comment and text != '\n':
                continue
            if text.startswith('#') and (item.start() == 0 or command[item.start()-1].isspace()
                                         or command[item.start()-1] in ';&|()'):
                comment = True
                continue
            if text in (';', '&', '|', '(', ')', '\n'):
                _, words = _redirect_state(command[segment_start:item.start()], {})
                if words and not _exec_only(words) and descriptors.get('1', False) is not False and descriptors.get('2', False) is not False:
                    if descriptors.get('1') is None or descriptors.get('2') is None:
                        uncertain = True
                    else:
                        return True
                descriptors = {}
                comment = False
                segment_start = item.end()
            elif text in ('>', '>>', '>|', '<', '<<') and i + 1 < len(tokens):
                previous = tokens[i-1] if i else None
                descriptor = (previous.group() if previous and previous.end() == item.start()
                              and previous.group().isdigit() else ('0' if text.startswith('<') else '1'))
                descriptor = descriptor.lstrip('0') or '0'
                if text in ('>', '<') and tokens[i+1].group() == '&' and i + 2 < len(tokens):
                    try:
                        target = shlex.split(tokens[i+2].group())
                        duplicate = (target[0].lstrip('0') or '0') if len(target) == 1 and target[0].isdigit() else ''
                    except ValueError:
                        duplicate = ''
                    target_null = descriptors.get(duplicate, False)
                    skip_until = i + 2
                    descriptors[descriptor] = target_null
                    continue
                try:
                    target = shlex.split(tokens[i+1].group())
                except ValueError:
                    continue
                target_null = (None if _dynamic_word(tokens[i+1].group())
                               else text.startswith('>') and _is_null_target(target))
                descriptors[descriptor] = target_null
        final_state, words = _redirect_state(command[segment_start:], {})
        if words and not _exec_only(words) and final_state.get('1', False) is not False and final_state.get('2', False) is not False:
            return None if final_state.get('1') is None or final_state.get('2') is None else True
        if words and not _exec_only(words) and descriptors.get('1', False) is not False and descriptors.get('2', False) is not False:
            return None if descriptors.get('1') is None or descriptors.get('2') is None else True
        if uncertain:
            return None
    return None if uncertain_redirect else False


def _dependency_hooks(lines, old_lines):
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
                parent_added = (tokens[i-2][2] or added) if key is not None else False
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
                if i + 1 >= len(tokens):
                    try:
                        incomplete_key = json.loads(token)
                    except (ValueError, TypeError):
                        incomplete_key = None
                    if (added and incomplete_key in ('dependencies', 'predependencies', 'postdependencies')
                            and (i == 0 or tokens[i-1][0] != ':')
                            and (not stack or stack[-1][0] != '[array]')):
                        found.append((line, False, None))
                    continue
                if tokens[i+1][0] != ':':
                    continue
                try:
                    key = json.loads(token)
                except (ValueError, TypeError):
                    continue
                if key not in ('dependencies', 'predependencies', 'postdependencies'):
                    continue
                if i + 2 >= len(tokens):
                    if added:
                        found.append((line, False, None))
                    continue
                value, value_line, value_added = tokens[i+2]
                parent_added = bool(stack and stack[-1] == ('scripts', True))
                if value.startswith('"') and (added or value_added or parent_added):
                    if (parent_added and not added and key != 'dependencies'
                            and (not value_added or _script_key_presence(old_lines, key) is not True)):
                        # The general lifecycle pass attributes parent activation.
                        continue
                    if parent_added and not added and not value_added:
                        old_presence = _script_key_presence(old_lines, key)
                        if old_presence is True:
                            continue
                        if old_presence is None:
                            found.append((line, False, None))
                            continue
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


def _script_key_presence(lines, key):
    """Return True, False, or None when script-key scope is not established."""
    groups = []
    for line, text, added in lines:
        if not groups or line != groups[-1][-1][0] + 1:
            groups.append([])
        groups[-1].append((line, text, added))
    uncertain = False
    for group in groups:
        tokens = [token.group() for _, line, _ in group for token in JSON_TOKEN.finditer(line)]
        known = bool(tokens and group[0][0] == 1 and tokens[0] == '{')
        stack = []
        for index, token in enumerate(tokens):
            if token in ('{', '['):
                parent = None
                if token == '{' and index >= 2 and tokens[index - 1] == ':':
                    try:
                        parent = json.loads(tokens[index - 2])
                    except ValueError:
                        pass
                stack.append(parent if token == '{' else '[array]')
            elif token in ('}', ']'):
                if stack:
                    stack.pop()
                else:
                    known = False
            elif token.startswith('"') and index + 1 < len(tokens) and tokens[index + 1] == ':':
                try:
                    if json.loads(token) == key:
                        if not known:
                            uncertain = True
                        elif stack == [None, 'scripts']:
                            return True
                except ValueError:
                    pass
    return None if uncertain else False


def _may_retain_script_key(lines, key):
    """Keep a removal uncertain if the new hunk may retain the script key."""
    return _script_key_presence(lines, key) is not False


def analyze(commits: List[Commit]) -> List[Finding]:
    findings = []  # type: List[Finding]
    items = []  # type: List[Tuple[Finding, str, Tuple[str, ...], object]]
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
                script_values = _script_values(file.new_lines)
                old_values = _script_values(tuple((number, value, True) for number, value, _ in file.old_lines))
                old_scripts = set()
                for entries in old_values.values():
                    for token, scope, _, key, _ in entries:
                        if token is not None and scope and key is not None:
                            try:
                                old_scripts.add((key, json.loads(token)))
                            except (TypeError, ValueError):
                                pass
                old_known = file.new or bool(file.old_lines and file.old_lines[0][0] == 1 and
                                             file.old_lines[0][1].lstrip().startswith('{'))
                for line, key, in_scripts in _activated_lifecycle_hooks(file.new_lines, file.old_lines):
                    kind = 'hook-added' if in_scripts else 'unreadable-diff'
                    text = ('added "{}" hook through scripts object'.format(key) if in_scripts else
                            'activated hook scope could not be inspected')
                    finding = Finding(index, kind, file.path, line,
                                      '{}: {}: {}:{}: {}'.format(commit.hash, kind, path, line, text))
                    findings.append(finding)
                    if in_scripts:
                        source = next((value for number, value in file.added if number == line), None)
                        if source is not None and re.fullmatch(r'\s*"scripts"\s*:\s*\{\s*,?\s*', source):
                            items.append((finding, _normal(source), file.aliases, None))
                for line, in_scripts, source in _dependency_hooks(file.new_lines, file.old_lines):
                    if in_scripts:
                        finding = Finding(index, 'hook-added', file.path, line,
                                          '{}: hook-added: {}:{}: added dependencies lifecycle script'.format(commit.hash, path, line))
                        findings.append(finding)
                        if source is not None:
                            items.append((finding, _normal(source), file.aliases, None))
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
                    messages = []  # type: List[Tuple[str, str, bool, object]]
                    hook = HOOK.search(value)
                    if hook:
                        messages.append(('hook-added', 'added "' + hook.group(1) + '" line', False, None))
                    script_assessments = [(script, scope, parent, key, inherited, _separate_null_redirects(script) if script is not None else None)
                                          for script, scope, parent, key, inherited in script_values.get(line, [])]
                    for script, in_scripts, parent_only, key, inherited, separate in script_assessments:
                        try:
                            identity = (key, json.loads(script)) if in_scripts and key is not None else None
                        except (TypeError, ValueError):
                            identity = None
                        dot_signal = _dot_script_signal(script) if script is not None else False
                        if inherited and in_scripts and dot_signal:
                            try:
                                if (key, json.loads(script)) in old_scripts:
                                    dot_signal = False
                                elif not old_known:
                                    dot_signal = None
                            except (TypeError, ValueError):
                                dot_signal = None
                        if dot_signal is True and in_scripts:
                            messages.append(('hidden-run', 'added line runs a dot-named local file', parent_only, identity))
                        elif dot_signal is None or (dot_signal and not in_scripts):
                            messages.append(('unreadable-diff', 'dot-script execution scope could not be inspected', parent_only, None))
                        if script is None or separate is None or (separate and not in_scripts):
                            messages.append(('unreadable-diff', 'shell redirect scope could not be inspected', parent_only, None))
                        elif in_scripts and separate:
                            if _combined_redirect(script) and not _portable_hidden_redirect(script):
                                messages.append(('unreadable-diff', 'shell redirect syntax depends on the shell', parent_only, None))
                            else:
                                messages.append(('hidden-run', 'added line sends all output to /dev/null', parent_only, identity))
                    for kind, message, parent_only, identity in messages:
                        finding = Finding(index, kind, file.path, line, '{}: {}: {}:{}: {}'.format(commit.hash, kind, path, line, message))
                        findings.append(finding)
                        if kind != 'unreadable-diff' and not parent_only:
                            items.append((finding, _normal(value), file.aliases, identity))
            name = parts[-1]
            if file.new and name.startswith('.') and any(name.endswith(suffix) and len(name) > len(suffix) for suffix in ('.sh', '.js', '.cjs', '.mjs')):
                finding = Finding(index, 'hidden-file', file.path, 0, '{}: hidden-file: {}: new file with a dot-name and a script suffix'.format(commit.hash, path))
                findings.append(finding)
                items.append((finding, '', file.aliases, None))
    cached_index = -1
    reachable = set()
    line_indexes = {}
    script_indexes = {}

    def normalized_diff(file):
        key = id(file)
        if key not in line_indexes:
            line_indexes[key] = ({_normal(value) for value in file.removed},
                                 {_normal(value) for _, value in file.added})
        return line_indexes[key]

    def hidden_scripts(file):
        key = id(file)
        if key not in script_indexes:
            old_values = _script_values(file.old_lines)
            all_new_values = _script_values(tuple((number, value, True) for number, value, _ in file.new_lines))

            def identities(entries, proven):
                found = set()
                for entry in entries:
                    if bool(entry[1]) is proven and entry[3] is not None and entry[0] is not None:
                        try:
                            found.add((entry[3], json.loads(entry[0])))
                        except (TypeError, ValueError):
                            pass
                return found

            old_entries = [entry for entries in old_values.values() for entry in entries]
            old_all = identities(old_entries, True)
            old_unknown = identities(old_entries, False)
            new = identities((entry for entries in all_new_values.values() for entry in entries), True)
            unknown_new = set()
            for entries in all_new_values.values():
                for token, in_scripts, _, script_key, _ in entries:
                    if not in_scripts:
                        try:
                            unknown_new.add((script_key, json.loads(token) if token is not None else None))
                        except (TypeError, ValueError):
                            unknown_new.add((None, None))
            # A hunk can end after a key or colon, before the value appears.
            # Index that uncertainty without rescanning the diff per finding.
            def scope_parent(scope_tokens, index):
                if scope_tokens[index] != '{':
                    return '[array]'
                if index >= 2 and scope_tokens[index - 1] == ':':
                    try:
                        parent = json.loads(scope_tokens[index - 2])
                    except ValueError:
                        return None
                    return parent if isinstance(parent, str) else None
                if index >= 1 and scope_tokens[index - 1] in ('[', ','):
                    return '[element]'
                return None

            groups = []
            for number, value, _ in file.new_lines:
                if not groups or number != groups[-1][-1][0] + 1:
                    groups.append([])
                groups[-1].append((number, value))
            for group in groups:
                source = '\n'.join(line for _, line in group)
                matches = list(JSON_TOKEN.finditer(source))
                tokens = [match.group() for match in matches]
                candidate_index = None
                # Find an unfinished quoted value in one pass. Searching for
                # every possible opening quote can become quadratic.
                quote_start = None
                escaped = False
                for offset, char in enumerate(source):
                    if quote_start is None:
                        if char == '"':
                            quote_start = offset
                    elif escaped:
                        escaped = False
                    elif char == '\\':
                        escaped = True
                    elif char == '"':
                        quote_start = None
                scope_tokens = ([tokens[index] for index, match in enumerate(matches)
                                 if match.end() <= quote_start]
                                if quote_start is not None else tokens)
                # If a visible scripts object continues past the hunk, the
                # unseen portion may still contain the script being checked.
                open_scopes = []
                root_known = bool(scope_tokens and group[0][0] == 1 and scope_tokens[0] == '{')
                for index, token in enumerate(scope_tokens):
                    if token in ('{', '['):
                        open_scopes.append(scope_parent(scope_tokens, index))
                    elif token in ('}', ']'):
                        if open_scopes:
                            open_scopes.pop()
                        else:
                            root_known = False
                if ((len(open_scopes) >= 2 and open_scopes[:2] == [None, 'scripts']) if root_known else
                        ('scripts' in open_scopes or None in open_scopes)):
                    unknown_new.add((None, None))
                if quote_start is not None:
                    if len(scope_tokens) >= 2 and scope_tokens[-1] == ':':
                        candidate_index = len(scope_tokens) - 2
                    elif (not scope_tokens or scope_tokens[-1] in ('{', ',') or
                          (len(scope_tokens) == 1 and scope_tokens[0] == ':')):
                        possible_scripts = (open_scopes == [None, 'scripts'] if root_known else
                                            not open_scopes or open_scopes[-1] in ('scripts', None))
                        possible_root = (open_scopes == [None] if root_known else
                                         not open_scopes or open_scopes == [None])
                        if possible_root or possible_scripts:
                            unknown_new.add((None, None))
                else:
                    if (scope_tokens and scope_tokens[-1].startswith('"') and
                            (len(scope_tokens) == 1 or scope_tokens[-2] in ('{', ','))):
                        candidate_index = len(scope_tokens) - 1
                    elif len(scope_tokens) >= 2 and scope_tokens[-1] == ':':
                        candidate_index = len(scope_tokens) - 2
                    elif len(scope_tokens) == 1 and scope_tokens[0] == ':':
                        unknown_new.add((None, None))
                    elif len(scope_tokens) >= 2 and scope_tokens[-2] == ':' and scope_tokens[-1].startswith('"'):
                        try:
                            json.loads(scope_tokens[-1])
                        except ValueError:
                            if len(scope_tokens) >= 3:
                                candidate_index = len(scope_tokens) - 3
                            else:
                                unknown_new.add((None, None))
                if candidate_index is not None:
                    known = bool(group[0][0] == 1 and scope_tokens[0] == '{')
                    stack = []
                    for index, token in enumerate(scope_tokens[:candidate_index]):
                        if token in ('{', '['):
                            stack.append(scope_parent(scope_tokens, index))
                        elif token in ('}', ']'):
                            if stack:
                                stack.pop()
                            else:
                                known = False
                    possible_scripts = (stack == [None, 'scripts'] if known else
                                        not stack or stack[-1] in ('scripts', None))
                    possible_root = (stack == [None] if known else
                                     not stack or stack == [None])
                    try:
                        parsed_key = json.loads(scope_tokens[candidate_index])
                    except ValueError:
                        if possible_root or possible_scripts:
                            unknown_new.add((None, None))
                    else:
                        if parsed_key == 'scripts' and possible_root:
                            unknown_new.add((None, None))
                        elif isinstance(parsed_key, str) and possible_scripts:
                            unknown_new.add((parsed_key, None))
            script_indexes[key] = (old_all, old_unknown, new, unknown_new)
        return script_indexes[key]

    for item, normalized, aliases, identity in items:
        hook_key = HOOK.search(normalized) if item.kind == 'hook-added' else None
        hook_name = hook_key.group(1) if hook_key else None
        if item.kind == 'hook-added' and not hook_name:
            key_token = re.match(r'\s*("(?:\\.|[^"\\])*")\s*:', normalized)
            if key_token:
                try:
                    decoded = json.loads(key_token.group(1))
                except (ValueError, TypeError):
                    decoded = None
                if decoded in ('dependencies', 'predependencies', 'postdependencies'):
                    hook_name = decoded
        if item.kind == 'hook-added' and not hook_name:
            hook_key = re.search(r'added "([a-z]+)" hook through scripts object', item.text)
            hook_name = hook_key.group(1) if hook_key else None

        def retained_hook(file):
            return bool(hook_name and _may_retain_script_key(file.new_lines, hook_name))

        def retained_hidden_script(file):
            if item.kind != 'hidden-run' or identity is None:
                return False
            _, _, new_scripts, _ = hidden_scripts(file)
            return identity in new_scripts

        def certain_hidden_removal(file):
            if item.kind != 'hidden-run' or identity is None:
                return True
            old_scripts, _, _, unknown_new = hidden_scripts(file)
            key, value = identity
            return (identity in old_scripts and
                    not any(candidate in unknown_new for candidate in
                            ((key, value), (key, None), (None, value), (None, None))))

        for later in commits[item.commit_index + 1:]:
            matches = [file for file in later.files if file.readable and
                       (file.path == item.path or file.path in aliases or item.path in file.aliases or
                        any(alias in file.aliases for alias in aliases)) and
                       (file.deleted if item.kind == 'hidden-file' else
                        (normalized in normalized_diff(file)[0] or
                         (item.kind == 'hidden-run' and identity is not None and
                          (identity in hidden_scripts(file)[0] or identity in hidden_scripts(file)[1]))) and
                        normalized not in normalized_diff(file)[1] and
                        not retained_hook(file) and not retained_hidden_script(file))]
            if matches:
                if item.commit_index != cached_index:
                    cached_index = item.commit_index
                    reachable = descendants(commits[cached_index].hash)
                if later.hash not in reachable:
                    continue
                location = _display(item.path) + (':' + str(item.line) if item.kind != 'hidden-file' else '')
                certain = not aliases and any(file.path == item.path and not file.aliases and
                                              certain_hidden_removal(file) for file in matches)
                removal = 'was removed' if certain else 'may have been removed'
                text = '{}: transient: {} {} {} again in {}'.format(commits[item.commit_index].hash, item.kind, location, removal, later.hash)
                findings.append(Finding(item.commit_index, 'transient', item.path, item.line, text))
                break
    return sorted(findings, key=lambda item: (item.commit_index, ORDER.index(item.kind), item.path, item.line, item.text))
