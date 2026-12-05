import json
import re
import shlex
from bisect import bisect_left, bisect_right
from collections import Counter
from typing import List, NamedTuple, Optional, Tuple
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
# Common interpreter suffixes for a hidden payload that a hook can start.
DOT_SUFFIXES = ('.sh', '.bash', '.zsh', '.js', '.cjs', '.mjs', '.ts', '.cts', '.mts',
                '.py', '.pl', '.rb', '.php', '.ps1')
LEADING_URL = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://')
COMMA_EXT_LIST = re.compile(r'^\.[A-Za-z0-9]+(?:,\.[A-Za-z0-9]+)+$')
FLAG_COMMA_EXT_LIST = re.compile(r'^(?:--?[A-Za-z0-9_-]+|[A-Za-z_][A-Za-z0-9_]*)=\.[A-Za-z0-9]+(?:,\.[A-Za-z0-9]+)+$')
PLAIN_ASSIGN_LHS = re.compile(r'^(?:--?[A-Za-z0-9][A-Za-z0-9_.-]*|[A-Za-z_][A-Za-z0-9_]*)$')
BRACE_SPLIT = re.compile(r'[{},]+')
JSON_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|[{}\[\]:,]|[^\s{}\[\]:,]+')
SHELL_TOKEN = re.compile(r'''(?:'[^']*'|"(?:\\.|[^"\\])*"|[^\s;&|<>()'"\\]+|\\.)+|>\||>>?|<<?|[;&|()\n]''')


class _ShellToken(NamedTuple):
    raw: str
    decoded: str
    start: int
    end: int
    is_op: bool


def _is_dot_script_name(name: str) -> bool:
    return (name.startswith('.')
            and any(name.endswith(suffix) and len(name) > len(suffix) for suffix in DOT_SUFFIXES))


def _is_dot_script_path(value: str) -> bool:
    return not LEADING_URL.match(value) and _is_dot_script_name(value.rsplit('/', 1)[-1])


def _is_comma_ext_list(word: str) -> bool:
    return bool(COMMA_EXT_LIST.fullmatch(word) or FLAG_COMMA_EXT_LIST.fullmatch(word))


def _is_dot_script_or_assignment(word: str) -> bool:
    if not word.endswith(DOT_SUFFIXES):
        return False
    if LEADING_URL.match(word) or _is_comma_ext_list(word):
        return False
    if '=' in word:
        lhs, rhs = word.split('=', 1)
        if PLAIN_ASSIGN_LHS.fullmatch(lhs) and LEADING_URL.match(rhs):
            return False
    tail = word.rsplit('/', 1)[-1]
    if _is_dot_script_name(tail):
        return True
    if '=' in tail:
        slen = next(len(s) for s in DOT_SUFFIXES if tail.endswith(s))
        pos = tail.find('=.')
        if pos != -1 and pos + 1 < len(tail) - slen:
            rhs = tail[pos + 1:]
            if not COMMA_EXT_LIST.fullmatch(rhs):
                return True
    return False


def _match_param_braces(text: str, quote_squote: bool = True) -> Tuple[dict, bool]:
    """Match ${...} openings to their closing '}' in O(N) time, honoring inner quotes and escapes."""
    matches = {}
    stack: List[Tuple[str, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if not stack:
            if ch == '$' and i + 1 < n and text[i + 1] == '{':
                stack.append(('param', i))
                i += 2
            else:
                i += 1
            continue
        mode, open_pos = stack[-1]
        if mode == 'squote':
            if ch == "'":
                stack.pop()
            i += 1
        elif mode == 'ansic':
            if ch == '\\' and i + 1 < n:
                i += 2
            elif ch == "'":
                stack.pop()
                i += 1
            else:
                i += 1
        elif mode == 'dquote':
            if ch == '\\' and i + 1 < n:
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                stack.append(('param', i))
                i += 2
            elif ch == '"':
                stack.pop()
                i += 1
            else:
                i += 1
        else:
            if ch == '\\' and i + 1 < n:
                i += 2
            elif quote_squote and ch == '$' and i + 1 < n and text[i + 1] == "'":
                stack.append(('ansic', i))
                i += 2
            elif quote_squote and ch == "'":
                stack.append(('squote', i))
                i += 1
            elif ch == '"':
                stack.append(('dquote', i))
                i += 1
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                stack.append(('param', i))
                i += 2
            elif ch == '}':
                stack.pop()
                matches[open_pos] = i
                i += 1
            else:
                i += 1
    had_unclosed = any(mode == 'param' for mode, _ in stack)
    return matches, had_unclosed


def _consume_simple_param(text: str, pos: int) -> int:
    """Consume a $var or $special expansion (not ${...}) at pos; return next_pos."""
    n = len(text)
    if pos >= n or text[pos] != '$' or pos + 1 >= n:
        return pos
    nxt = text[pos + 1]
    if nxt.isalpha() or nxt == '_':
        i = pos + 2
        while i < n and (text[i].isalnum() or text[i] == '_'):
            i += 1
        return i
    if nxt in '@*?$!#-0123456789':
        return pos + 2
    return pos


def _param_brace_operand(inner: str) -> Optional[str]:
    """Extract the right-hand operand from a ${...} parameter expansion body, if any."""
    n = len(inner)
    if n == 0:
        return None
    i = 1 if inner[0] in '!#' else 0
    if i >= n:
        return None
    if inner[i].isalpha() or inner[i] == '_':
        i += 1
        while i < n and (inner[i].isalnum() or inner[i] == '_'):
            i += 1
    elif inner[i].isdigit():
        i += 1
        while i < n and inner[i].isdigit():
            i += 1
    elif inner[i] in '@*?$!#-':
        i += 1
    else:
        return None
    if i < n and inner[i] == '[':
        bracket_depth = 1
        quote = ''
        j = i + 1
        while j < n and bracket_depth > 0:
            ch = inner[j]
            if quote == "'":
                if ch == "'":
                    quote = ''
                j += 1
            elif quote == 'ansic':
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == "'":
                    quote = ''
                    j += 1
                else:
                    j += 1
            elif quote == '"':
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == '"':
                    quote = ''
                    j += 1
                else:
                    j += 1
            else:
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == '$' and j + 1 < n and inner[j + 1] == "'":
                    quote = 'ansic'
                    j += 2
                elif ch in ("'", '"'):
                    quote = ch
                    j += 1
                elif ch == '[':
                    bracket_depth += 1
                    j += 1
                elif ch == ']':
                    bracket_depth -= 1
                    j += 1
                else:
                    j += 1
        if bracket_depth != 0:
            return None
        i = j
    if i >= n:
        return None
    rest = inner[i:]
    if rest[:2] in ('//',):
        return _pattern_subst_replacement(rest[2:])
    if rest[0] == '/':
        return _pattern_subst_replacement(rest[1:])
    if rest[:2] in (':-', ':=', ':+', ':?', '##', '%%', '^^', ',,'):
        return rest[2:]
    if rest[0] in '-=+?#%^,:':
        return rest[1:]
    return None


def _pattern_subst_replacement(body: str) -> str:
    """Return the replacement portion after the first unescaped '/' in ${var/pat/repl}."""
    j = 0
    n = len(body)
    stack: List[str] = []
    while j < n:
        ch = body[j]
        if stack:
            mode = stack[-1]
            if mode == 'squote':
                if ch == "'":
                    stack.pop()
                j += 1
            elif mode == 'ansic':
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == "'":
                    stack.pop()
                    j += 1
                else:
                    j += 1
            elif mode in ('backtick', 'backtick_dq'):
                if ch == '\\' and j + 1 < n:
                    nxt = body[j + 1]
                    if nxt in ('\\', '$', '`') or (mode == 'backtick_dq' and nxt == '"'):
                        j += 2
                    else:
                        j += 1
                elif ch == '`':
                    stack.pop()
                    j += 1
                else:
                    j += 1
            elif mode == 'dquote':
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == '{':
                    stack.append('param')
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == '(':
                    stack.append('subcmd')
                    j += 2
                elif ch == '`':
                    stack.append('backtick_dq')
                    j += 1
                elif ch == '"':
                    stack.pop()
                    j += 1
                else:
                    j += 1
            elif mode == 'subcmd':
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == "'":
                    stack.append('ansic')
                    j += 2
                elif ch == "'":
                    stack.append('squote')
                    j += 1
                elif ch == '"':
                    stack.append('dquote')
                    j += 1
                elif ch == '$' and j + 1 < n and body[j + 1] == '{':
                    stack.append('param')
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == '(':
                    stack.append('subcmd')
                    j += 2
                elif ch == '(':
                    stack.append('subcmd')
                    j += 1
                elif ch == '`':
                    stack.append('backtick')
                    j += 1
                elif ch == ')':
                    stack.pop()
                    j += 1
                else:
                    j += 1
            else:
                if ch == '\\' and j + 1 < n:
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == "'":
                    stack.append('ansic')
                    j += 2
                elif ch == "'":
                    stack.append('squote')
                    j += 1
                elif ch == '"':
                    stack.append('dquote')
                    j += 1
                elif ch == '$' and j + 1 < n and body[j + 1] == '{':
                    stack.append('param')
                    j += 2
                elif ch == '$' and j + 1 < n and body[j + 1] == '(':
                    stack.append('subcmd')
                    j += 2
                elif ch == '`':
                    stack.append('backtick')
                    j += 1
                elif ch == '}':
                    stack.pop()
                    j += 1
                else:
                    j += 1
            continue
        if ch == '\\' and j + 1 < n:
            j += 2
        elif ch == '$' and j + 1 < n and body[j + 1] == '{':
            stack.append('param')
            j += 2
        elif ch == '$' and j + 1 < n and body[j + 1] == '(':
            stack.append('subcmd')
            j += 2
        elif ch == '`':
            stack.append('backtick')
            j += 1
        elif ch == '$' and j + 1 < n and body[j + 1] == "'":
            stack.append('ansic')
            j += 2
        elif ch == "'":
            stack.append('squote')
            j += 1
        elif ch == '"':
            stack.append('dquote')
            j += 1
        elif ch == '/':
            return body[j + 1:]
        else:
            j += 1
    return ''


def _unquote_param_operand(operand: str, quote_squote: bool = True) -> str:
    """Decode quotes and escapes in a ${...} operand while keeping nested ${...} raw."""
    if not any(ch in operand for ch in '\'"\\'):
        return operand
    matches, _ = _match_param_braces(operand, quote_squote)
    out: List[str] = []
    i = 0
    n = len(operand)
    mode = ''
    while i < n:
        ch = operand[i]
        if mode == "'":
            if ch == "'":
                mode = ''
            else:
                out.append(ch)
            i += 1
        elif mode == '"':
            if ch == '\\' and i + 1 < n:
                nxt = operand[i + 1]
                if nxt in ('"', '\\', '$', '`'):
                    out.append(nxt)
                elif nxt != '\n':
                    out.append('\\')
                    out.append(nxt)
                i += 2
            elif ch == '$' and i + 1 < n and operand[i + 1] == '{' and i in matches:
                close = matches[i]
                out.append(operand[i:close + 1])
                i = close + 1
            elif ch == '"':
                mode = ''
                i += 1
            elif ch == '$':
                nxt_p = _consume_simple_param(operand, i)
                if (nxt_p > i and nxt_p < n
                        and operand[nxt_p] in ('"', '\\')
                        and not (operand[nxt_p] == '\\' and nxt_p + 1 < n and operand[nxt_p + 1] == '\n')):
                    out.append('${' + operand[i + 1:nxt_p] + '}')
                    i = nxt_p
                else:
                    out.append(ch)
                    i += 1
            else:
                out.append(ch)
                i += 1
        else:
            if ch == '\\' and i + 1 < n:
                nxt = operand[i + 1]
                if nxt != '\n':
                    out.append(nxt)
                i += 2
            elif ch == '$' and i + 1 < n and operand[i + 1] == '{' and i in matches:
                close = matches[i]
                out.append(operand[i:close + 1])
                i = close + 1
            elif quote_squote and ch == '$' and i + 1 < n and operand[i + 1] == "'":
                i, _ = _decode_ansi_c_quote(operand, i + 2, out)
            elif ch == '$' and i + 1 < n and operand[i + 1] == '"':
                mode = '"'
                i += 2
            elif (ch == "'" and quote_squote) or ch == '"':
                mode = ch
                i += 1
            elif ch == '$':
                nxt_p = _consume_simple_param(operand, i)
                if (nxt_p > i and nxt_p < n
                        and not (operand[nxt_p] == '\\' and nxt_p + 1 < n and operand[nxt_p + 1] == '\n')
                        and (operand[nxt_p] in ('"', '\\')
                             or (quote_squote and operand[nxt_p] == "'")
                             or (operand[nxt_p] == '$' and nxt_p + 1 < n
                                 and ((quote_squote and operand[nxt_p + 1] == "'")
                                      or operand[nxt_p + 1] == '"')))):
                    out.append('${' + operand[i + 1:nxt_p] + '}')
                    i = nxt_p
                else:
                    out.append(ch)
                    i += 1
            else:
                out.append(ch)
                i += 1
    return ''.join(out)


def _dot_prefix_len(text: str) -> int:
    """Return length of a trailing dot-script component prefix if text starts one, else 0."""
    if not text or LEADING_URL.match(text):
        return 0
    tail = text.rsplit('/', 1)[-1]
    if tail.startswith('.') and not COMMA_EXT_LIST.fullmatch(tail):
        return len(tail)
    if '=.' in tail:
        if '=' in text:
            lhs, rhs_all = text.split('=', 1)
            if PLAIN_ASSIGN_LHS.fullmatch(lhs) and LEADING_URL.match(rhs_all):
                return 0
        pos = tail.find('=.')
        rhs = tail[pos + 1:]
        if not COMMA_EXT_LIST.fullmatch(rhs):
            return len(rhs)
    return 0


def _flatten_param_operand(operand: str, quote_squote: bool, depth: int) -> str:
    """Resolve nested ${...} operands to their unquoted inner text for prefix/suffix continuity."""
    if depth <= 0 or '${' not in operand:
        return operand
    matches, _ = _match_param_braces(operand, quote_squote)
    if not matches:
        return operand
    out: List[str] = []
    i = 0
    n = len(operand)
    while i < n:
        if operand[i] == '$' and i + 1 < n and operand[i + 1] == '{' and i in matches:
            close = matches[i]
            raw_inner = _param_brace_operand(operand[i + 2:close])
            if raw_inner:
                unq = _unquote_param_operand(raw_inner, quote_squote)
                out.append(_flatten_param_operand(unq, quote_squote, depth - 1))
            i = close + 1
            continue
        out.append(operand[i])
        i += 1
    return ''.join(out)


DOT_SUFFIX_PREFIXES = ('.cjs', '.mjs', '.sh', '.js', '.cj', '.mj', '.s', '.j', '.c', '.m', '.')


def _canon_dot_tail(tail: str) -> str:
    for pref in DOT_SUFFIX_PREFIXES:
        if tail.endswith(pref):
            return pref
    return ''


def _word_has_param_dot_script_pass(
        word: str, depth: int, quote_squote: bool, flatten: bool = True) -> Tuple[bool, bool]:
    """Single O(N) pass to detect dot-script paths formed via parameter/special-var expansions."""
    if '$' not in word or ('.' not in word and "$'" not in word):
        return False, False
    if depth <= 0:
        return True, False
    matches, had_unclosed = _match_param_braces(word, quote_squote)

    def matches_operand(candidate: str) -> bool:
        if not candidate:
            return False
        if _is_dot_script_or_assignment(candidate):
            return True
        if '$' in candidate:
            matched, _ = _word_has_param_dot_script_pass(candidate, depth - 1, quote_squote, flatten=False)
            if matched:
                return True
        return False

    n = len(word)
    # Strip trailing $var / ${...} expansions (which may expand to empty string) in O(N).
    eff_end = n
    i = 0
    while i < n:
        if word[i] == '$':
            if i + 1 < n and word[i + 1] == '{':
                close = matches.get(i)
                nxt = close + 1 if close is not None else i
            else:
                nxt = _consume_simple_param(word, i)
            if nxt > i:
                if eff_end == n:
                    eff_end = i
                i = nxt
                continue
        eff_end = n
        i += 1
    if 0 < eff_end < n and _is_dot_script_or_assignment(word[:eff_end]):
        return True, had_unclosed

    scan_end = eff_end if 0 < eff_end < n and word[:eff_end].endswith(DOT_SUFFIXES) else n
    ends_with_suffix = word[:scan_end].endswith(DOT_SUFFIXES)
    slen_word = next((len(s) for s in DOT_SUFFIXES if word[:scan_end].endswith(s)), 0) if ends_with_suffix else 0
    last_slash = word.rfind('/', 0, scan_end)
    non_comma_ext_last = -1
    for idx in range(scan_end - 1, max(-1, last_slash), -1):
        ch = word[idx]
        if not (ch.isalnum() or ch in '.,'):
            non_comma_ext_last = idx
            break

    is_url_word = bool(LEADING_URL.match(word))
    if not is_url_word and '=' in word:
        lhs, rhs = word.split('=', 1)
        if PLAIN_ASSIGN_LHS.fullmatch(lhs) and LEADING_URL.match(rhs):
            is_url_word = True

    def _add_state(states: dict, at_start: bool, tail: str, dot_len: int) -> None:
        key = (at_start, _canon_dot_tail(tail))
        prev = states.get(key)
        if prev is None or dot_len > prev:
            states[key] = dot_len

    def _advance_operand_states(states: dict, flat_op: str, reset_on_eq: bool = False) -> dict:
        # Preserve existing states for operators that can expand to empty string (e.g. :+, +, #, %, /).
        next_states = dict(states)
        if LEADING_URL.match(flat_op):
            return next_states
        if '=' in flat_op:
            lhs, rhs = flat_op.split('=', 1)
            if PLAIN_ASSIGN_LHS.fullmatch(lhs) and LEADING_URL.match(rhs):
                return next_states
        slash_idx = flat_op.rfind('/')
        eq_idx = flat_op.rfind('=') if reset_on_eq else -1
        sep_idx = max(slash_idx, eq_idx)
        if sep_idx == -1:
            op_dot = _dot_prefix_len(flat_op)
            for (at_s, tail), dlen in states.items():
                ntail = _canon_dot_tail(tail + flat_op)
                ndlen = dlen + len(flat_op) if dlen > 0 else 0
                if op_dot > 0 and (at_s or (not reset_on_eq and '=.' in flat_op)):
                    ndlen = max(ndlen, op_dot)
                _add_state(next_states, at_s and not flat_op, ntail, ndlen)
        else:
            after = flat_op[sep_idx + 1:]
            after_dot = _dot_prefix_len(after) if after else 0
            _add_state(next_states, after == '', after, after_dot)
        return next_states

    def _states_end_dot_script(states: dict) -> bool:
        for (_, tail), dlen in states.items():
            if dlen > 0 and tail.endswith(DOT_SUFFIXES):
                slen = next(len(s) for s in DOT_SUFFIXES if tail.endswith(s))
                if dlen > slen:
                    return True
        return False

    # Single linear pass over word[0:scan_end]: visits every character at most once (strict O(N)).
    comp_states = {(True, ''): 0}
    comp_saw_param = False
    rhs_states = {(True, ''): 0}
    rhs_saw_param = False
    p = 0
    while p < scan_end:
        ch = word[p]
        if ch == '/':
            comp_states = {(True, ''): 0}
            comp_saw_param = False
            rhs_states = {(True, ''): 0}
            rhs_saw_param = False
            p += 1
            continue
        if ch == '=':
            new_comp = {}
            for (at_s, tail), dlen in comp_states.items():
                _add_state(new_comp, False, (tail + '=')[-4:], dlen + 1 if dlen > 0 else 0)
            comp_states = new_comp
            rhs_states = {(True, ''): 0}
            rhs_saw_param = False
            p += 1
            continue
        if ch == '$':
            if p + 1 < scan_end and word[p + 1] == '{':
                close = matches.get(p)
                if close is None or close >= scan_end:
                    # Unclosed ${: jump to end of component (O(1) amortized).
                    break
                comp_saw_param = True
                rhs_saw_param = True
                raw_operand = _param_brace_operand(word[p + 2:close])
                if raw_operand:
                    operand = _unquote_param_operand(raw_operand, quote_squote)
                    at_any_start = any(at_s for at_s, _ in comp_states) or any(at_s for at_s, _ in rhs_states)
                    if (at_any_start or '/' in operand) and matches_operand(operand):
                        return True, had_unclosed
                    flat_op = (
                        _flatten_param_operand(operand, quote_squote, depth - 1)
                        if (flatten and '${' in operand)
                        else operand
                    )
                    if flat_op != operand and (at_any_start or '/' in flat_op) and _is_dot_script_or_assignment(flat_op):
                        return True, had_unclosed
                    if not is_url_word:
                        comp_states = _advance_operand_states(comp_states, flat_op, reset_on_eq=False)
                        rhs_states = _advance_operand_states(rhs_states, flat_op, reset_on_eq=True)
                        if close + 1 >= eff_end or close + 1 == scan_end:
                            if _states_end_dot_script(comp_states) or _states_end_dot_script(rhs_states):
                                return True, had_unclosed
                else:
                    comp_states = {k: (v + 1 if v > 0 else 0) for k, v in comp_states.items()}
                    rhs_states = {k: (v + 1 if v > 0 else 0) for k, v in rhs_states.items()}
                p = close + 1
                continue
            nxt_p = _consume_simple_param(word, p)
            if nxt_p > p and nxt_p <= scan_end:
                comp_saw_param = True
                rhs_saw_param = True
                comp_states = {k: (v + 1 if v > 0 else 0) for k, v in comp_states.items()}
                rhs_states = {k: (v + 1 if v > 0 else 0) for k, v in rhs_states.items()}
                p = nxt_p
                continue
        lit_start = p
        while p < scan_end and word[p] not in '$/=':
            p += 1
        if p == lit_start:
            # Literal standalone '$' (not a valid param expansion).
            p += 1
        lit_chunk = word[lit_start:p]
        lit_len = p - lit_start
        new_comp = {}
        for (at_s, tail), dlen in comp_states.items():
            ntail = (tail + lit_chunk)[-4:]
            if p == scan_end and not is_url_word and comp_saw_param:
                if ends_with_suffix:
                    if at_s and word[lit_start] == '.' and scan_end - lit_start > slen_word:
                        if non_comma_ext_last >= lit_start or not COMMA_EXT_LIST.fullmatch(word[lit_start:scan_end]):
                            return True, had_unclosed
                    if dlen > 0 and dlen + lit_len > slen_word:
                        return True, had_unclosed
                if dlen > 0 and ntail.endswith(DOT_SUFFIXES):
                    slen = next(len(s) for s in DOT_SUFFIXES if ntail.endswith(s))
                    if dlen + lit_len > slen:
                        return True, had_unclosed
            ndlen = lit_len if (at_s and word[lit_start] == '.') else (dlen + lit_len if dlen > 0 else 0)
            _add_state(new_comp, False, ntail, ndlen)
        comp_states = new_comp
        new_rhs = {}
        for (at_s, tail), dlen in rhs_states.items():
            ntail = (tail + lit_chunk)[-4:]
            if p == scan_end and not is_url_word and rhs_saw_param:
                if ends_with_suffix:
                    if at_s and word[lit_start] == '.' and scan_end - lit_start > slen_word:
                        if non_comma_ext_last >= lit_start or not COMMA_EXT_LIST.fullmatch(word[lit_start:scan_end]):
                            return True, had_unclosed
                    if dlen > 0 and dlen + lit_len > slen_word:
                        return True, had_unclosed
                if dlen > 0 and ntail.endswith(DOT_SUFFIXES):
                    slen = next(len(s) for s in DOT_SUFFIXES if ntail.endswith(s))
                    if dlen + lit_len > slen:
                        return True, had_unclosed
            ndlen = lit_len if (at_s and word[lit_start] == '.') else (dlen + lit_len if dlen > 0 else 0)
            _add_state(new_rhs, False, ntail, ndlen)
        rhs_states = new_rhs

    if p == scan_end and not is_url_word and (comp_saw_param or rhs_saw_param):
        if _states_end_dot_script(comp_states) or _states_end_dot_script(rhs_states):
            return True, had_unclosed

    if had_unclosed and ends_with_suffix and not is_url_word:
        last_rbrace = word.rfind('}', 0, scan_end)
        if last_rbrace != -1 and last_rbrace + 1 < scan_end and word[last_rbrace + 1] in './':
            if _is_dot_script_or_assignment(word[last_rbrace + 1:scan_end]):
                return True, had_unclosed
        # Also inspect disjoint top-level closed ${...} spans after any unclosed outer ${.
        next_allowed = p
        for open_pos in sorted(matches):
            if open_pos < next_allowed:
                continue
            close_pos = matches[open_pos]
            next_allowed = close_pos + 1
            raw_operand = _param_brace_operand(word[open_pos + 2:close_pos])
            if raw_operand:
                operand = _unquote_param_operand(raw_operand, quote_squote)
                if matches_operand(operand):
                    return True, had_unclosed
    return False, had_unclosed


def _word_has_param_dot_script(word: str, depth: int = 8) -> bool:
    """Detect dot-script paths formed via parameter/special-var expansions in O(depth*N) time."""
    if '$' not in word or ('.' not in word and "$'" not in word):
        return False
    if depth <= 0:
        return True
    matched, _ = _word_has_param_dot_script_pass(word, depth, True)
    if matched:
        return True
    if "'" in word and '${' in word:
        matched_literal, _ = _word_has_param_dot_script_pass(word, depth, False)
        if matched_literal:
            return True
    return False


RANGE_BRACE = re.compile(r'^(?:([A-Za-z])\.\.([A-Za-z])|(-?\d+)\.\.(-?\d+))(?:\.\.(-?\d+))?$')


def _mask_param_braces(word: str, include_slash_hint: bool = True, optional_hints: bool = False) -> str:
    """Replace ${...} parameter expansions with simple $0 preserving slash, dot-prefix, and suffix-fragment hints."""
    if '${' not in word:
        return word
    matches, _ = _match_param_braces(word, True)
    buf: List[str] = []
    i = 0
    n = len(word)
    while i < n:
        if word[i] == '$' and i + 1 < n and word[i + 1] == '{':
            close = matches.get(i)
            if close is not None:
                if not include_slash_hint:
                    buf.append('$0')
                    i = close + 1
                    continue
                raw_op = _param_brace_operand(word[i + 2:close])
                op = _flatten_param_operand(_unquote_param_operand(raw_op), True, 6) if raw_op else ''
                slash_hint = '/' if '/' in op else ''
                raw_tail_comp = op.rsplit('/', 1)[-1] if op else ''
                tail_comp = _strip_trailing_simple_params(raw_tail_comp) if raw_tail_comp else ''
                eq_hint = '=' if ('=' in raw_tail_comp and (raw_tail_comp.endswith('=') or (_dot_prefix_len(op) > 0 and not raw_tail_comp.startswith('.')))) else ''
                rhs_tail = raw_tail_comp.rsplit('=', 1)[-1] if '=' in raw_tail_comp else raw_tail_comp
                is_bare_suffix = raw_tail_comp in DOT_SUFFIX_PREFIXES or rhs_tail in DOT_SUFFIX_PREFIXES
                prefix_hint = slash_hint + eq_hint + ('.x' if op and _dot_prefix_len(op) > 0 and not is_bare_suffix else '')
                suffix_hint = ''
                if tail_comp:
                    for flen in (4, 3, 2, 1):
                        if len(tail_comp) >= flen:
                            frag = tail_comp[-flen:]
                            if any(frag in s for s in DOT_SUFFIXES):
                                suffix_hint = frag
                                break
                hint = prefix_hint + '$0' + suffix_hint
                if optional_hints and hint != '$0':
                    buf.append('{' + hint + ',$0}')
                else:
                    buf.append(hint)
                i = close + 1
            else:
                buf.append('$0')
                i = n
            continue
        buf.append(word[i])
        i += 1
    return ''.join(buf)


def _non_param_brace_parts(word: str) -> List[str]:
    """Return brace/comma-split segments outside ${...} parameter expansions."""
    masked = _mask_param_braces(word)
    if '{' not in masked and '}' not in masked and ',' not in masked:
        return []
    parts: List[str] = []
    pos = 0
    for m in BRACE_SPLIT.finditer(masked):
        seg = masked[pos:m.start()]
        if seg and not (pos > 0 and masked[pos - 1] == '}' and '/' not in seg and '=' not in seg):
            parts.append(seg)
        pos = m.end()
    tail = masked[pos:]
    if tail and not (pos > 0 and masked[pos - 1] == '}' and '/' not in tail and '=' not in tail):
        parts.append(tail)
    return parts


def _expand_range_brace(body: str, max_items: int = 16) -> Optional[List[str]]:
    """Expand a bash {start..end[..step]} brace range into bounded representative values."""
    m = RANGE_BRACE.fullmatch(body)
    if not m:
        return None
    step_raw = m.group(5)
    if step_raw is not None:
        step = abs(int(step_raw))
        if step == 0:
            step = 1
    else:
        step = 1
    if m.group(1) is not None:
        start_ord = ord(m.group(1))
        end_ord = ord(m.group(2))
        delta = step if end_ord >= start_ord else -step
        vals = [chr(c) for c in range(start_ord, end_ord + (1 if delta > 0 else -1), delta)]
        if len(vals) <= max_items:
            return vals
        picks = [vals[0], vals[-1]]
        for ch in ('s', 'h', 'j', 'c', 'm', '.'):
            if ch in vals and ch not in picks:
                picks.append(ch)
        return picks
    start_num = int(m.group(3))
    end_num = int(m.group(4))
    delta = step if end_num >= start_num else -step
    count = abs(end_num - start_num) // step + 1
    if count <= max_items:
        return [str(v) for v in range(start_num, end_num + (1 if delta > 0 else -1), delta)]
    last_val = start_num + delta * (count - 1)
    return [str(start_num), str(last_val)]


def _find_brace_expansion(text: str) -> Optional[Tuple[int, int, List[str]]]:
    """Find a balanced {...} containing a top-level comma or bash range in O(N) time."""
    stack: List[List] = []
    for i, ch in enumerate(text):
        if ch == '{':
            stack.append([i, [], False])
        elif ch == ',' and stack:
            stack[-1][1].append(i)
        elif ch == '}' and stack:
            open_idx, commas, has_nested = stack.pop()
            if stack:
                stack[-1][2] = True
            if commas:
                alts: List[str] = []
                prev = open_idx + 1
                for comma in commas:
                    alts.append(text[prev:comma])
                    prev = comma + 1
                alts.append(text[prev:i])
                return open_idx, i, alts
            if not has_nested:
                range_alts = _expand_range_brace(text[open_idx + 1:i])
                if range_alts is not None:
                    return open_idx, i, range_alts
    return None


def _last_top_level_slash(text: str) -> int:
    """Return index of the last '/' at brace depth 0, or -1."""
    depth = 0
    last = -1
    for i, ch in enumerate(text):
        if ch == '{':
            depth += 1
        elif ch == '}' and depth > 0:
            depth -= 1
        elif ch == '/' and depth == 0:
            last = i
    return last


def _strip_trailing_simple_params(text: str) -> str:
    """Strip trailing $0/$var simple parameter placeholders from text in O(N) time."""
    if '$' not in text:
        return text
    n = len(text)
    eff_end = n
    i = 0
    while i < n:
        if text[i] == '$':
            nxt = _consume_simple_param(text, i)
            if nxt > i:
                if eff_end == n:
                    eff_end = i
                i = nxt
                continue
        eff_end = n
        i += 1
    return text[:eff_end]


def _split_top_level_commas(inner: str) -> List[str]:
    """Split a brace body on commas at brace depth 0 in O(N) time."""
    parts: List[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(inner):
        if ch == '{':
            depth += 1
        elif ch == '}' and depth > 0:
            depth -= 1
        elif ch == ',' and depth == 0:
            parts.append(inner[start:i])
            start = i + 1
    parts.append(inner[start:])
    return parts


def _brace_tail_can_end_dot_suffix(
        tail: str, depth: int = 8, budget: Optional[List[int]] = None) -> bool:
    """Return True if brace-bearing tail can plausibly end with .sh, .js, .cjs, or .mjs."""
    if budget is None:
        budget = [256]
    if depth <= 0 or budget[0] <= 0:
        return True
    budget[0] -= 1
    cur = _strip_trailing_simple_params(tail)
    for _ in range(16):
        if not cur:
            return False
        if cur.endswith(DOT_SUFFIXES):
            return True
        last_rbrace = cur.rfind('}')
        if last_rbrace == -1:
            return False
        lit_after = cur[last_rbrace + 1:]
        if lit_after:
            return any(suffix.endswith(lit_after) for suffix in DOT_SUFFIXES)
        bdepth = 0
        open_idx = -1
        for i in range(last_rbrace, -1, -1):
            ch = cur[i]
            if ch == '}':
                bdepth += 1
            elif ch == '{':
                bdepth -= 1
                if bdepth == 0:
                    open_idx = i
                    break
        if open_idx == -1:
            return True
        inner = cur[open_idx + 1:last_rbrace]
        alts = _split_top_level_commas(inner)
        if len(alts) == 1:
            if '{' in inner or '}' in inner:
                return False
            range_alts = _expand_range_brace(inner)
            if range_alts is None:
                return False
            alts = range_alts
        prefix_end = _strip_trailing_simple_params(cur[:open_idx])[-4:]
        has_empty_alt = False
        for alt in alts:
            clean_alt = _strip_trailing_simple_params(alt)
            if not clean_alt:
                has_empty_alt = True
                if any(prefix_end.endswith(s) for s in DOT_SUFFIXES):
                    return True
                continue
            if '{' in clean_alt and '}' in clean_alt:
                if _brace_tail_can_end_dot_suffix(prefix_end + clean_alt, depth - 1, budget):
                    return True
                if '{,' in clean_alt or ',}' in clean_alt or ',,' in clean_alt:
                    has_empty_alt = True
                    if any(prefix_end.endswith(s) for s in DOT_SUFFIXES):
                        return True
                continue
            combined = prefix_end + clean_alt
            if combined.endswith(DOT_SUFFIXES) or any(s.endswith(clean_alt) for s in DOT_SUFFIXES):
                return True
        if has_empty_alt:
            cur = _strip_trailing_simple_params(cur[:open_idx])
            continue
        return False
    return True


def _brace_expr_dot_start_info(
        expr: str, start: int, end: int, brace_info: dict,
        depth: int, budget: List[int]) -> Tuple[bool, bool, bool, bool]:
    """Return (starts_dot, internal_sep_dot, can_empty, ends_sep) for expr[start:end] in O(N) time."""
    if depth <= 0 or budget[0] <= 0:
        return True, True, True, True
    budget[0] -= 1
    if start >= end:
        return False, False, True, False
    i = start
    at_start = True
    all_can_empty = True
    prev_can_end_sep = False
    starts_dot = False
    internal_sep_dot = False
    while i < end:
        info = brace_info.get(i) if expr[i] == '{' else None
        if info is not None and info[0] < end:
            close, spans, range_alts = info
            grp_starts_dot = False
            grp_internal_dot = False
            grp_can_empty = False
            grp_ends_sep = False
            if range_alts is not None:
                for alt in range_alts:
                    if not alt:
                        grp_can_empty = True
                    else:
                        if alt[0] in '.$':
                            grp_starts_dot = True
                        if alt[-1] in '/=':
                            grp_ends_sep = True
            else:
                for s0, s1 in spans:
                    adot, aint, aempty, asep = _brace_expr_dot_start_info(
                        expr, s0, s1, brace_info, depth - 1, budget)
                    grp_starts_dot = grp_starts_dot or adot
                    grp_internal_dot = grp_internal_dot or aint
                    grp_can_empty = grp_can_empty or aempty
                    grp_ends_sep = grp_ends_sep or asep
            if grp_internal_dot:
                internal_sep_dot = True
            if grp_starts_dot:
                if at_start:
                    starts_dot = True
                if prev_can_end_sep:
                    internal_sep_dot = True
            if not grp_can_empty:
                at_start = False
                all_can_empty = False
                prev_can_end_sep = grp_ends_sep
            else:
                prev_can_end_sep = prev_can_end_sep or grp_ends_sep
            i = close + 1
            continue
        lit_start = i
        i += 1
        while i < end and not (expr[i] == '{' and i in brace_info and brace_info[i][0] < end):
            i += 1
        lit = expr[lit_start:i]
        if lit.startswith(('.', '$')):
            if at_start:
                starts_dot = True
            if prev_can_end_sep:
                internal_sep_dot = True
        if '/.' in lit or '=.' in lit or '/$' in lit or '=$' in lit:
            internal_sep_dot = True
        at_start = False
        all_can_empty = False
        prev_can_end_sep = lit.endswith(('/', '='))
    return starts_dot, internal_sep_dot, all_can_empty, prev_can_end_sep


def _brace_tail_can_produce_dot_script(tail: str) -> bool:
    """Conservative overflow fallback: True only if tail can both start with '.' and end with a dot-script suffix."""
    if not tail:
        return False
    brace_info = {}
    stack: List[List] = []
    for idx, ch in enumerate(tail):
        if ch == '{':
            stack.append([idx, [], False])
        elif ch == ',' and stack:
            stack[-1][1].append(idx)
        elif ch == '}' and stack:
            open_idx, commas, has_nested = stack.pop()
            if stack:
                stack[-1][2] = True
            if commas:
                spans: List[Tuple[int, int]] = []
                prev = open_idx + 1
                for cpos in commas:
                    spans.append((prev, cpos))
                    prev = cpos + 1
                spans.append((prev, idx))
                brace_info[open_idx] = (idx, spans, None)
            elif not has_nested:
                range_alts = _expand_range_brace(tail[open_idx + 1:idx])
                if range_alts is not None:
                    brace_info[open_idx] = (idx, None, range_alts)
    starts_dot, internal_sep_dot, _, _ = _brace_expr_dot_start_info(tail, 0, len(tail), brace_info, 8, [256])
    if not (starts_dot or internal_sep_dot):
        return False
    return _brace_tail_can_end_dot_suffix(tail)


def _brace_expansion_has_dot_script_masked(masked: str, max_candidates: int) -> bool:
    """Check whether masked bash brace expansion alternatives form a dot-script."""
    if '{' not in masked or '}' not in masked or (',' not in masked and '..' not in masked):
        return False
    if LEADING_URL.match(masked):
        return False
    if '=' in masked:
        lhs, rhs = masked.split('=', 1)
        if PLAIN_ASSIGN_LHS.fullmatch(lhs) and LEADING_URL.match(rhs):
            return False
    slash = _last_top_level_slash(masked)
    target = masked[slash + 1:] if slash != -1 else masked
    if '{' not in target or '}' not in target or (',' not in target and '..' not in target):
        return _is_dot_script_or_assignment(target) or _word_has_param_dot_script(target)
    queue = [target]
    seen = 0
    while queue:
        current = queue.pop(0)
        found = _find_brace_expansion(current)
        if found is None:
            if _is_dot_script_or_assignment(current) or _word_has_param_dot_script(current):
                return True
            continue
        open_idx, close_idx, alts = found
        prefix = current[:open_idx]
        suffix = current[close_idx + 1:]
        for alt in alts:
            seen += 1
            if seen > max_candidates:
                return _brace_tail_can_produce_dot_script(target)
            candidate = prefix + alt + suffix
            if '{' in candidate and '}' in candidate and (',' in candidate or '..' in candidate):
                queue.append(candidate)
            elif _is_dot_script_or_assignment(candidate) or _word_has_param_dot_script(candidate):
                return True
    return False


def _brace_expansion_has_dot_script(word: str, max_candidates: int = 64) -> bool:
    """Check whether bash brace expansion alternatives (with shared prefix/suffix) form a dot-script."""
    if '{' not in word or '}' not in word or (',' not in word and '..' not in word):
        return False
    if '.' not in word and "$'" not in word:
        return False
    masked = _mask_param_braces(word, include_slash_hint=True)
    if _brace_expansion_has_dot_script_masked(masked, max_candidates):
        return True
    if '${' in word and '{' in masked and '}' in masked and (',' in masked or '..' in masked):
        masked_opt = _mask_param_braces(word, include_slash_hint=True, optional_hints=True)
        if masked_opt != masked and _brace_expansion_has_dot_script_masked(masked_opt, max_candidates):
            return True
    return False


def _unescape_raw_json_string(raw: str) -> str:
    text = raw[1:-1] if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"' else raw[1:] if raw.startswith('"') else raw
    out = []
    i = 0
    n = len(text)
    simple = {'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}
    while i < n:
        if text[i] == '\\' and i + 1 < n:
            nxt = text[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == 'u' and i + 6 <= n:
                hex_part = text[i + 2:i + 6]
                if all(c in '0123456789abcdefABCDEF' for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
        out.append(text[i])
        i += 1
    return ''.join(out)


def _decode_ansi_c_quote(text: str, start: int, buf: List[str]) -> Tuple[int, bool]:
    """Decode bash/zsh $'...' starting at the char after $', returning (next_index, closed)."""
    n = len(text)
    i = start
    closed = False
    while i < n:
        ch = text[i]
        if ch == "'":
            closed = True
            end = i
            i += 1
            break
        if ch == '\\' and i + 1 < n:
            i += 2
            continue
        i += 1
    else:
        end = n
    body = text[start:end]
    j = 0
    m = len(body)
    simple = {'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b', 'f': '\f', 'n': '\n',
              'r': '\r', 't': '\t', 'v': '\v', '\\': '\\', "'": "'", '"': '"', '?': '?'}
    while j < m:
        ch = body[j]
        if ch == '\\' and j + 1 < m:
            nxt = body[j + 1]
            if nxt in simple:
                buf.append(simple[nxt])
                j += 2
                continue
            if nxt == 'c' and j + 2 < m:
                if body[j + 2] == '\\' and j + 3 < m and body[j + 3] == '\\':
                    code = ord('\\') & 0x1F
                    j += 4
                else:
                    code = ord(body[j + 2]) & 0x1F
                    j += 3
                if code == 0:
                    break
                buf.append(chr(code))
                continue
            if nxt == 'x' and j + 2 < m:
                k = j + 2
                while k < m and k < j + 4 and body[k] in '0123456789abcdefABCDEF':
                    k += 1
                if k > j + 2:
                    code = int(body[j + 2:k], 16)
                    j = k
                    if code == 0:
                        break
                    buf.append(chr(code))
                    continue
            if nxt in 'uU' and j + 2 < m:
                limit = 4 if nxt == 'u' else 8
                k = j + 2
                while k < m and k < j + 2 + limit and body[k] in '0123456789abcdefABCDEF':
                    k += 1
                if k > j + 2:
                    code = int(body[j + 2:k], 16)
                    if code <= 0x10FFFF:
                        j = k
                        if code == 0:
                            break
                        buf.append(chr(code))
                        continue
            if nxt in '01234567':
                k = j + 1
                while k < m and k < j + 4 and body[k] in '01234567':
                    k += 1
                code = int(body[j + 1:k], 8) & 0xFF
                j = k
                if code == 0:
                    break
                buf.append(chr(code))
                continue
        if ch == '\x00':
            break
        buf.append(ch)
        j += 1
    return i, closed


def _skip_line_cont(text: str, pos: int) -> int:
    """Advance past any \\<newline> line continuations starting at pos."""
    n = len(text)
    while pos + 1 < n and text[pos] == '\\' and text[pos + 1] == '\n':
        pos += 2
    return pos


def _param_dq_allows_squote(text: str, start: int) -> bool:
    """Return True if a ${...} inside double quotes uses a pattern operator or quoted subscript where single quotes quote."""
    n = len(text)
    i = _skip_line_cont(text, start)
    if i >= n:
        return False
    if text[i] in ('#', '!'):
        nxt_i = _skip_line_cont(text, i + 1)
        if nxt_i < n and (text[nxt_i].isalnum() or text[nxt_i] in '_@*?$!#-'):
            i = nxt_i
    ch = text[i]
    if ch.isalpha() or ch == '_':
        i = _skip_line_cont(text, i + 1)
        while i < n and (text[i].isalnum() or text[i] == '_'):
            i = _skip_line_cont(text, i + 1)
    elif ch.isdigit():
        i = _skip_line_cont(text, i + 1)
        while i < n and text[i].isdigit():
            i = _skip_line_cont(text, i + 1)
    elif ch in '@*?$!#-':
        i = _skip_line_cont(text, i + 1)
    else:
        return False
    saw_squote_in_sub = False
    if i < n and text[i] == '[':
        depth = 1
        quote = ''
        j = i + 1
        limit = min(n, i + 256)
        while j < limit and depth > 0:
            c = text[j]
            if quote == "'":
                if c == "'":
                    quote = ''
                j += 1
            elif quote == 'ansic':
                if c == '\\' and j + 1 < n:
                    j += 2
                elif c == "'":
                    quote = ''
                    j += 1
                else:
                    j += 1
            elif quote == '"':
                if c == '\\' and j + 1 < n:
                    j += 2
                elif c == '"':
                    quote = ''
                    j += 1
                else:
                    j += 1
            else:
                if c == '\\' and j + 1 < n:
                    j += 2
                elif c == '$' and j + 1 < n and text[j + 1] == "'":
                    quote = 'ansic'
                    saw_squote_in_sub = True
                    j += 2
                elif c == "'":
                    quote = "'"
                    saw_squote_in_sub = True
                    j += 1
                elif c == '"':
                    quote = '"'
                    j += 1
                elif c == '[':
                    depth += 1
                    j += 1
                elif c == ']':
                    depth -= 1
                    j += 1
                else:
                    j += 1
        if depth != 0:
            return False
        i = _skip_line_cont(text, j)
    return saw_squote_in_sub or (i < n and text[i] in '#%/^,')


def _read_heredoc_delim(command: str, start: int, ansi_c: bool = True) -> Tuple[str, bool, bool, int, str]:
    """Read a heredoc delimiter word starting at start, returning (delim, was_quoted, has_delim, end_index, norm_raw)."""
    n = len(command)
    i = start
    buf: List[str] = []
    raw_buf: List[str] = []
    quote = ''
    was_quoted = False
    while i < n:
        ch = command[i]
        if quote == "'":
            raw_buf.append(ch)
            if ch == "'":
                quote = ''
            else:
                buf.append(ch)
            i += 1
        elif quote == '"':
            if ch == '\\' and i + 1 < n:
                nxt = command[i + 1]
                if nxt == '\n':
                    i += 2
                    continue
                raw_buf.append(ch)
                raw_buf.append(nxt)
                if nxt in ('"', '\\', '$', '`'):
                    buf.append(nxt)
                else:
                    buf.append('\\')
                    buf.append(nxt)
                i += 2
            elif ch == '"':
                raw_buf.append(ch)
                quote = ''
                i += 1
            else:
                raw_buf.append(ch)
                buf.append(ch)
                i += 1
        else:
            if ch in ' \t\n;&|()<>':
                break
            if ch == '\\' and i + 1 < n:
                nxt = command[i + 1]
                if nxt == '\n':
                    i += 2
                    continue
                was_quoted = True
                raw_buf.append(ch)
                raw_buf.append(nxt)
                buf.append(nxt)
                i += 2
            elif ansi_c and ch == '$':
                nxt_i = _skip_line_cont(command, i + 1)
                if nxt_i < n and command[nxt_i] == "'":
                    was_quoted = True
                    next_i, closed = _decode_ansi_c_quote(command, nxt_i + 1, buf)
                    if not closed:
                        return '', False, False, start, ''
                    raw_buf.append("$'" + command[nxt_i + 1:next_i])
                    i = next_i
                elif nxt_i < n and command[nxt_i] == '"':
                    was_quoted = True
                    raw_buf.append('$"')
                    quote = '"'
                    i = nxt_i + 1
                else:
                    raw_buf.append(ch)
                    buf.append(ch)
                    i += 1
            elif ch in ("'", '"'):
                was_quoted = True
                raw_buf.append(ch)
                quote = ch
                i += 1
            else:
                raw_buf.append(ch)
                buf.append(ch)
                i += 1
    if quote or not raw_buf:
        return '', False, False, start, ''
    return ''.join(buf), was_quoted, True, i, ''.join(raw_buf)


def _consume_heredocs(
        command: str, start: int, pending: List[Tuple[str, bool, bool]],
        out: List[str], heredoc_bodies: Optional[List[Tuple[str, bool]]]) -> int:
    """Consume pending heredoc bodies starting right after '\\n'; return new index."""
    n = len(command)
    i = start
    for delim, strip_tabs, was_quoted in pending:
        body_lines: List[str] = []
        while i < n:
            nl = command.find('\n', i)
            if nl == -1:
                line = command[i:]
                next_i = n
            else:
                line = command[i:nl]
                next_i = nl + 1
            check_line = line.lstrip('\t') if strip_tabs else line
            i = next_i
            if check_line == delim:
                out.append('\n')
                break
            body_lines.append(line)
            out.append('\n')
        if heredoc_bodies is not None and body_lines:
            heredoc_bodies.append(('\n'.join(body_lines), was_quoted))
    pending.clear()
    return i


def _precompute_array_assign_subscripts(command: str) -> dict:
    """Precompute valid bash array-assignment '[' -> ']' spans in a single O(N) pass."""
    if '[' not in command or '=' not in command:
        return {}
    n = len(command)
    matched = {}
    stack: List[Tuple[int, bool]] = []
    quote = ''
    comment = False
    at_word_start = True
    prev_unescaped = ''
    paren_depth = 0
    pending_heredocs: List[Tuple[str, bool, bool]] = []
    i = 0
    while i < n:
        ch = command[i]
        if comment:
            if ch == '\n':
                comment = False
                at_word_start = True
                prev_unescaped = ''
                i += 1
                if pending_heredocs:
                    i = _consume_heredocs(command, i, pending_heredocs, [], None)
                continue
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                quote = ''
                at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if quote == 'ansic':
            if ch == '\\' and i + 1 < n:
                i += 2
            else:
                if ch == "'":
                    quote = ''
                    at_word_start = False
                i += 1
            prev_unescaped = ''
            continue
        if quote == '"':
            if ch == '\\' and i + 1 < n:
                i += 2
                prev_unescaped = ''
                continue
            if ch == '"':
                quote = ''
                at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if ch == '\\' and i + 1 < n:
            if command[i + 1] == '\n':
                i += 2
                continue
            at_word_start = False
            prev_unescaped = ''
            i += 2
            continue
        if ch == '#' and at_word_start:
            comment = True
            prev_unescaped = ''
            i += 1
            continue
        if ch == "'" and prev_unescaped == '$':
            quote = 'ansic'
            at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if ch == '(':
            paren_depth += 1
            at_word_start = True
            prev_unescaped = ''
            i += 1
            continue
        if ch == ')' and paren_depth > 0:
            paren_depth -= 1
            at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if ch == ';' and paren_depth == 0:
            stack.clear()
            at_word_start = True
            prev_unescaped = ''
            i += 1
            continue
        if ch == '<' and not stack:
            second_lt = _skip_line_cont(command, i + 1)
            if second_lt < n and command[second_lt] == '<':
                third = _skip_line_cont(command, second_lt + 1)
                if third < n and command[third] == '<':
                    at_word_start = False
                    prev_unescaped = ''
                    i = third + 1
                    continue
                j = third
                strip_tabs = False
                if j < n and command[j] == '-':
                    strip_tabs = True
                    j += 1
                while j < n:
                    if command[j] in ' \t':
                        j += 1
                    elif command[j] == '\\' and j + 1 < n and command[j + 1] == '\n':
                        j += 2
                    else:
                        break
                delim, was_quoted, has_delim, end_j, _ = _read_heredoc_delim(command, j, ansi_c=True)
                if has_delim:
                    pending_heredocs.append((delim, strip_tabs, was_quoted))
                    at_word_start = False
                    prev_unescaped = ''
                    i = end_j
                    continue
        if ch == '\n' and pending_heredocs:
            at_word_start = True
            prev_unescaped = ''
            i = _consume_heredocs(command, i + 1, pending_heredocs, [], None)
            continue
        if ch == '[':
            is_cand = prev_unescaped.isalnum() or prev_unescaped == '_'
            stack.append((i, is_cand))
            at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        if ch == ']' and stack:
            open_idx, is_cand = stack.pop()
            if is_cand:
                after = _skip_line_cont(command, i + 1)
                is_eq = (after < n and command[after] == '=')
                if not is_eq and after < n and command[after] == '+':
                    after2 = _skip_line_cont(command, after + 1)
                    is_eq = (after2 < n and command[after2] == '=')
                if is_eq:
                    matched[open_idx] = i
            at_word_start = False
            prev_unescaped = ''
            i += 1
            continue
        at_word_start = ch in ' \t\n;&|()'
        prev_unescaped = ch
        i += 1
    return matched


def _normalize_dot_script_shell_pass(
        command: str, strip_comments: bool, ansi_c: bool,
        heredoc_bodies: Optional[List[Tuple[str, bool]]],
        squote_in_param_dq: bool) -> Tuple[str, bool, bool]:
    """Single pass collapsing \\<newline> continuations and optionally stripping # comments and heredoc bodies."""
    out: List[str] = []
    frames = ['cmd']
    arith_depths: List[int] = []
    subscript_depths: List[int] = []
    array_subscripts = _precompute_array_assign_subscripts(command) if ansi_c else {}
    comment = False
    at_word_start = True
    prev_unescaped_char = ''
    pending_heredocs: List[Tuple[str, bool, bool]] = []
    saw_param_dq = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        mode = frames[-1]
        if comment:
            if ch == '\n':
                out.append('\n')
                comment = False
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                if pending_heredocs:
                    i = _consume_heredocs(command, i, pending_heredocs, out, heredoc_bodies)
                continue
            if mode in ('backtick', 'backtick_dq') and ch == '`':
                out.append(ch)
                comment = False
                frames.pop()
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            out.append(' ')
            prev_unescaped_char = ''
            i += 1
            continue
        if mode == 'squote':
            out.append(ch)
            if ch == "'":
                frames.pop()
                at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if mode == 'ansic':
            if ch == '\\' and i + 1 < n:
                out.append(ch)
                out.append(command[i + 1])
                i += 2
            else:
                out.append(ch)
                if ch == "'":
                    frames.pop()
                    at_word_start = False
                i += 1
            prev_unescaped_char = ''
            continue
        if mode == 'dquote':
            if ch == '\\' and i + 1 < n:
                nxt = command[i + 1]
                if nxt == '\n':
                    i += 2
                    continue
                out.append(ch)
                out.append(nxt)
                prev_unescaped_char = ''
                i += 2
                continue
            if ch == '(' and prev_unescaped_char == '$':
                nxt_p = _skip_line_cont(command, i + 1)
                if nxt_p < n and command[nxt_p] == '(':
                    out.append('((')
                    frames.append('arith')
                    arith_depths.append(0)
                    at_word_start = True
                    prev_unescaped_char = ''
                    i = nxt_p + 1
                    continue
                out.append(ch)
                frames.append('wordsub')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if ansi_c and ch == '[' and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('subscript')
                subscript_depths.append(1)
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '{' and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('param_dq_sq' if _param_dq_allows_squote(command, i + 1) else 'param_dq')
                saw_param_dq = True
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '`':
                out.append(ch)
                frames.append('backtick_dq')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '"':
                out.append(ch)
                frames.pop()
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            out.append(ch)
            prev_unescaped_char = ch
            i += 1
            continue
        if mode in ('param', 'param_dq', 'param_dq_sq'):
            allow_sq = mode in ('param', 'param_dq_sq') or squote_in_param_dq
            if ch == '\\' and i + 1 < n:
                nxt = command[i + 1]
                if nxt == '\n':
                    i += 2
                    continue
                out.append(ch)
                out.append(nxt)
                prev_unescaped_char = ''
                i += 2
                continue
            if ansi_c and allow_sq and ch == "'" and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('ansic')
                prev_unescaped_char = ''
                i += 1
                continue
            if allow_sq and ch == "'":
                out.append(ch)
                frames.append('squote')
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '"':
                out.append(ch)
                frames.append('dquote')
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '(' and prev_unescaped_char == '$':
                nxt_p = _skip_line_cont(command, i + 1)
                if nxt_p < n and command[nxt_p] == '(':
                    out.append('((')
                    frames.append('arith')
                    arith_depths.append(0)
                    at_word_start = True
                    prev_unescaped_char = ''
                    i = nxt_p + 1
                    continue
                out.append(ch)
                frames.append('wordsub')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if ansi_c and ch == '[' and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('subscript')
                subscript_depths.append(1)
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '{' and prev_unescaped_char == '$':
                out.append(ch)
                if mode in ('param_dq', 'param_dq_sq'):
                    frames.append('param_dq_sq' if _param_dq_allows_squote(command, i + 1) else 'param_dq')
                    saw_param_dq = True
                else:
                    frames.append('param')
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '`':
                out.append(ch)
                frames.append('backtick_dq' if mode in ('param_dq', 'param_dq_sq') else 'backtick')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '}':
                out.append(ch)
                frames.pop()
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            out.append(ch)
            prev_unescaped_char = ch
            i += 1
            continue
        if mode in ('arith', 'subscript'):
            if ch == '\\' and i + 1 < n:
                nxt = command[i + 1]
                if nxt == '\n':
                    i += 2
                    continue
                out.append(ch)
                out.append(nxt)
                at_word_start = False
                prev_unescaped_char = ''
                i += 2
                continue
            if ansi_c and ch == "'" and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('ansic')
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == "'":
                out.append(ch)
                frames.append('squote')
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '"':
                out.append(ch)
                frames.append('dquote')
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '{' and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('param')
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '(' and prev_unescaped_char == '$':
                nxt_p = _skip_line_cont(command, i + 1)
                if nxt_p < n and command[nxt_p] == '(':
                    out.append('((')
                    frames.append('arith')
                    arith_depths.append(0)
                    at_word_start = True
                    prev_unescaped_char = ''
                    i = nxt_p + 1
                    continue
                out.append(ch)
                frames.append('wordsub')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if ansi_c and ch == '[' and prev_unescaped_char == '$':
                out.append(ch)
                frames.append('subscript')
                subscript_depths.append(1)
                at_word_start = False
                prev_unescaped_char = ''
                i += 1
                continue
            if ch == '`':
                out.append(ch)
                frames.append('backtick')
                at_word_start = True
                prev_unescaped_char = ''
                i += 1
                continue
            if mode == 'arith':
                if strip_comments and ch == '#' and at_word_start:
                    comment = True
                    out.append(' ')
                    prev_unescaped_char = ''
                    i += 1
                    continue
                if ch == '(':
                    arith_depths[-1] += 1
                    out.append(ch)
                    at_word_start = True
                    prev_unescaped_char = ''
                    i += 1
                    continue
                if ch == ')':
                    if arith_depths[-1] > 0:
                        arith_depths[-1] -= 1
                        out.append(ch)
                        at_word_start = True
                        prev_unescaped_char = ''
                        i += 1
                        continue
                    nxt_p = _skip_line_cont(command, i + 1)
                    if nxt_p < n and command[nxt_p] == ')':
                        out.append('))')
                        frames.pop()
                        arith_depths.pop()
                        at_word_start = False
                        prev_unescaped_char = ''
                        i = nxt_p + 1
                        continue
                    out.append(ch)
                    frames.pop()
                    arith_depths.pop()
                    frames.append('paren')
                    at_word_start = True
                    prev_unescaped_char = ''
                    i += 1
                    continue
            else:
                if ch == '[':
                    subscript_depths[-1] += 1
                    out.append(ch)
                    prev_unescaped_char = ''
                    i += 1
                    continue
                if ch == ']':
                    subscript_depths[-1] -= 1
                    out.append(ch)
                    if subscript_depths[-1] == 0:
                        frames.pop()
                        subscript_depths.pop()
                        at_word_start = False
                    prev_unescaped_char = ''
                    i += 1
                    continue
            out.append(ch)
            if mode == 'arith':
                at_word_start = ch in ' \t\n;&|()'
            prev_unescaped_char = ch
            i += 1
            continue
        if ch == '\\' and i + 1 < n:
            nxt = command[i + 1]
            if nxt == '\n':
                i += 2
                continue
            out.append(ch)
            out.append(nxt)
            at_word_start = False
            prev_unescaped_char = ''
            i += 2
            continue
        if mode in ('backtick', 'backtick_dq') and ch == '`':
            out.append(ch)
            frames.pop()
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == '`':
            out.append(ch)
            frames.append('backtick')
            at_word_start = True
            prev_unescaped_char = ''
            i += 1
            continue
        if ansi_c and ch == "'" and prev_unescaped_char == '$':
            out.append(ch)
            frames.append('ansic')
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == "'":
            out.append(ch)
            frames.append('squote')
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == '"':
            out.append(ch)
            frames.append('dquote')
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == '{' and prev_unescaped_char == '$':
            out.append(ch)
            frames.append('param')
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == '(' and prev_unescaped_char in ('$', '<', '>'):
            if prev_unescaped_char == '$':
                nxt_p = _skip_line_cont(command, i + 1)
                if nxt_p < n and command[nxt_p] == '(':
                    out.append('((')
                    frames.append('arith')
                    arith_depths.append(0)
                    at_word_start = True
                    prev_unescaped_char = ''
                    i = nxt_p + 1
                    continue
            out.append(ch)
            frames.append('wordsub')
            at_word_start = True
            prev_unescaped_char = ''
            i += 1
            continue
        if ansi_c and ch == '[' and prev_unescaped_char == '$':
            out.append(ch)
            frames.append('subscript')
            subscript_depths.append(1)
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == '(':
            nxt_p = _skip_line_cont(command, i + 1)
            if ansi_c and mode in ('cmd', 'paren', 'wordsub') and nxt_p < n and command[nxt_p] == '(':
                out.append('((')
                frames.append('arith')
                arith_depths.append(0)
                at_word_start = True
                prev_unescaped_char = ''
                i = nxt_p + 1
                continue
            out.append(ch)
            frames.append('paren')
            at_word_start = True
            prev_unescaped_char = ''
            i += 1
            continue
        if (ansi_c and ch == '[' and mode in ('cmd', 'paren', 'wordsub')
                and i in array_subscripts):
            out.append(ch)
            frames.append('subscript')
            subscript_depths.append(1)
            at_word_start = False
            prev_unescaped_char = ''
            i += 1
            continue
        if ch == ')' and len(frames) > 1 and mode in ('wordsub', 'paren'):
            out.append(ch)
            closed = frames.pop()
            at_word_start = (closed == 'paren')
            prev_unescaped_char = ''
            i += 1
            continue
        if strip_comments and ch == '#' and at_word_start:
            comment = True
            out.append(' ')
            prev_unescaped_char = ''
            i += 1
            continue
        if mode in ('cmd', 'paren', 'wordsub') and ch == '<':
            second_lt = _skip_line_cont(command, i + 1)
            if second_lt < n and command[second_lt] == '<':
                third = _skip_line_cont(command, second_lt + 1)
                if third < n and command[third] == '<':
                    out.append('<<<')
                    at_word_start = False
                    prev_unescaped_char = ''
                    i = third + 1
                    continue
                j = third
                strip_tabs = False
                if j < n and command[j] == '-':
                    strip_tabs = True
                    j += 1
                while j < n:
                    if command[j] in ' \t':
                        j += 1
                    elif command[j] == '\\' and j + 1 < n and command[j + 1] == '\n':
                        j += 2
                    else:
                        break
                delim, was_quoted, has_delim, end_j, norm_raw = _read_heredoc_delim(command, j, ansi_c=ansi_c)
                if has_delim:
                    out.append(('<<-' if strip_tabs else '<<') + norm_raw)
                    pending_heredocs.append((delim, strip_tabs, was_quoted))
                    at_word_start = False
                    prev_unescaped_char = ''
                    i = end_j
                    continue
        if ch == '\n' and pending_heredocs and mode in ('cmd', 'paren', 'wordsub'):
            out.append('\n')
            at_word_start = True
            prev_unescaped_char = ''
            i = _consume_heredocs(command, i + 1, pending_heredocs, out, heredoc_bodies)
            continue
        out.append(ch)
        at_word_start = ch in ' \t\n;&|()'
        prev_unescaped_char = ch
        i += 1
    return ''.join(out), saw_param_dq, len(frames) > 1


def _normalize_dot_script_shell(
        command: str, strip_comments: bool = True, ansi_c: bool = True,
        heredoc_bodies: Optional[List[Tuple[str, bool]]] = None,
        force_param_dq_squote: bool = False) -> str:
    """Collapse unquoted/double-quoted \\<newline> continuations and optionally strip # comments and heredoc bodies."""
    first_bodies: Optional[List[Tuple[str, bool]]] = [] if heredoc_bodies is not None else None
    result, saw_param_dq, unclosed = _normalize_dot_script_shell_pass(
        command, strip_comments, ansi_c, first_bodies, force_param_dq_squote)
    if not force_param_dq_squote and unclosed and saw_param_dq and "'" in command:
        retry_bodies: Optional[List[Tuple[str, bool]]] = [] if heredoc_bodies is not None else None
        alt_result, _, alt_unclosed = _normalize_dot_script_shell_pass(
            command, strip_comments, ansi_c, retry_bodies, True)
        if not alt_unclosed:
            if heredoc_bodies is not None and retry_bodies is not None:
                heredoc_bodies.extend(retry_bodies)
            return alt_result
    if heredoc_bodies is not None and first_bodies is not None:
        heredoc_bodies.extend(first_bodies)
    return result


def _extract_backtick(text: str, start: int, in_dquote: bool) -> Tuple[str, int]:
    """Collect and unescape a POSIX backtick body starting after the opening backtick."""
    out = []
    i = start
    n = len(text)
    escapable = ('\\', '$', '`', '"') if in_dquote else ('\\', '$', '`')
    while i < n:
        ch = text[i]
        if ch == '`':
            return ''.join(out), i + 1
        if ch == '\\' and i + 1 < n:
            nxt = text[i + 1]
            if nxt in escapable:
                out.append(nxt)
                i += 2
                continue
            if nxt == '\n':
                i += 2
                continue
        out.append(ch)
        i += 1
    return ''.join(out), n


def _scan_shell_words_pass(
        text: str, backtick_depth: int, squote_in_param_dq: bool, ansi_c: bool = True) -> Tuple[Optional[List[str]], bool, bool]:
    """Single O(N) shell word scan tracking nested $(...), backticks, quotes, and ${...}."""
    words: List[str] = []
    bufs: List[List[str]] = [[]]
    word_quoted: List[bool] = [False]
    saw_word_part: List[bool] = [False]
    frames = ['cmd']
    case_states: List[List[str]] = [[]]
    at_cmd_pos: List[bool] = [True]
    saw_param_dq = False
    i = 0
    n = len(text)

    def flush():
        if bufs[-1] or saw_word_part[-1]:
            word = ''.join(bufs[-1])
            was_quoted = word_quoted[-1]
            if word:
                words.append(word)
            bufs[-1].clear()
            word_quoted[-1] = False
            saw_word_part[-1] = False
            if frames[-1] in ('cmd', 'subcmd', 'paren'):
                cs = case_states[-1]
                top_state = cs[-1] if cs else ''
                if top_state == 'expect_in' and not was_quoted and word == 'in':
                    cs[-1] = 'expect_pat_start'
                    at_cmd_pos[-1] = True
                elif top_state == 'expect_word':
                    cs[-1] = 'expect_in'
                    at_cmd_pos[-1] = False
                elif top_state == 'expect_pat_start':
                    if not was_quoted and word == 'esac':
                        cs.pop()
                        at_cmd_pos[-1] = True
                    else:
                        cs[-1] = 'in_pat'
                        at_cmd_pos[-1] = False
                elif top_state == 'in_pat':
                    at_cmd_pos[-1] = False
                elif not was_quoted and at_cmd_pos[-1]:
                    if word == 'case':
                        cs.append('expect_word')
                        at_cmd_pos[-1] = False
                    elif word == 'esac' and cs and cs[-1] == 'in_body':
                        cs.pop()
                        at_cmd_pos[-1] = True
                    elif word in ('if', 'then', 'elif', 'else', 'do', 'while', 'until', '{', '!', 'time'):
                        at_cmd_pos[-1] = True
                    else:
                        at_cmd_pos[-1] = False
                else:
                    at_cmd_pos[-1] = False

    while i < n:
        ch = text[i]
        mode = frames[-1]
        if mode == 'squote':
            if ch == "'":
                frames.pop()
            else:
                bufs[-1].append(ch)
            i += 1
        elif mode == 'param_squote':
            bufs[-1].append(ch)
            if ch == "'":
                frames.pop()
            i += 1
        elif mode == 'param_ansic':
            if ch == '\\' and i + 1 < n:
                bufs[-1].append(ch)
                bufs[-1].append(text[i + 1])
                i += 2
            else:
                bufs[-1].append(ch)
                if ch == "'":
                    frames.pop()
                i += 1
        elif mode == 'dquote':
            if ch == '\\' and i + 1 < n:
                nxt = text[i + 1]
                if nxt in ('"', '\\', '$', '`'):
                    bufs[-1].append(nxt)
                elif nxt != '\n':
                    bufs[-1].append('\\')
                    bufs[-1].append(nxt)
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                bufs[-1].append('${')
                frames.append('param_dq_sq' if _param_dq_allows_squote(text, i + 2) else 'param_dq')
                saw_param_dq = True
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '(':
                saw_word_part[-1] = True
                bufs.append([])
                word_quoted.append(False)
                saw_word_part.append(False)
                frames.append('subcmd')
                case_states.append([])
                at_cmd_pos.append(True)
                i += 2
            elif ch == '`':
                saw_word_part[-1] = True
                if backtick_depth <= 0:
                    return None, saw_param_dq, True
                inner, i = _extract_backtick(text, i + 1, True)
                subwords = _scan_shell_words(inner, backtick_depth - 1, ansi_c=ansi_c)
                if subwords is None:
                    return None, saw_param_dq, True
                words.extend(subwords)
            elif ch == '"':
                frames.pop()
                i += 1
            elif ch == '$':
                nxt_p = _consume_simple_param(text, i)
                if (nxt_p > i and nxt_p < n
                        and (text[nxt_p] in ('"', '\\', '`')
                             or (text[nxt_p] == '$' and nxt_p + 1 < n and text[nxt_p + 1] == '('))):
                    bufs[-1].append('${' + text[i + 1:nxt_p] + '}')
                    i = nxt_p
                else:
                    bufs[-1].append(ch)
                    i += 1
            else:
                bufs[-1].append(ch)
                i += 1
        elif mode == 'param_dquote':
            if ch == '\\' and i + 1 < n:
                nxt = text[i + 1]
                if nxt != '\n':
                    bufs[-1].append(ch)
                    bufs[-1].append(nxt)
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                bufs[-1].append('${')
                frames.append('param_dq_sq' if _param_dq_allows_squote(text, i + 2) else 'param_dq')
                saw_param_dq = True
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '(':
                bufs[-1].append('${_}')
                bufs.append([])
                word_quoted.append(False)
                saw_word_part.append(False)
                frames.append('subcmd')
                case_states.append([])
                at_cmd_pos.append(True)
                i += 2
            elif ch == '`':
                bufs[-1].append('${_}')
                if backtick_depth <= 0:
                    return None, saw_param_dq, True
                inner, i = _extract_backtick(text, i + 1, True)
                subwords = _scan_shell_words(inner, backtick_depth - 1, ansi_c=ansi_c)
                if subwords is None:
                    return None, saw_param_dq, True
                words.extend(subwords)
            elif ch == '"':
                bufs[-1].append(ch)
                frames.pop()
                i += 1
            else:
                bufs[-1].append(ch)
                i += 1
        elif mode in ('param', 'param_dq', 'param_dq_sq'):
            allow_sq = mode in ('param', 'param_dq_sq') or squote_in_param_dq
            if ch == '}':
                bufs[-1].append('}')
                frames.pop()
                i += 1
            elif ch == '\\' and i + 1 < n:
                nxt = text[i + 1]
                if nxt != '\n':
                    bufs[-1].append(ch)
                    bufs[-1].append(nxt)
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                bufs[-1].append('${')
                if mode in ('param_dq', 'param_dq_sq'):
                    frames.append('param_dq_sq' if _param_dq_allows_squote(text, i + 2) else 'param_dq')
                    saw_param_dq = True
                else:
                    frames.append('param')
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '(':
                bufs[-1].append('${_}')
                bufs.append([])
                word_quoted.append(False)
                saw_word_part.append(False)
                frames.append('subcmd')
                case_states.append([])
                at_cmd_pos.append(True)
                i += 2
            elif ch == '`':
                bufs[-1].append('${_}')
                if backtick_depth <= 0:
                    return None, saw_param_dq, True
                inner, i = _extract_backtick(text, i + 1, mode in ('param_dq', 'param_dq_sq'))
                subwords = _scan_shell_words(inner, backtick_depth - 1, ansi_c=ansi_c)
                if subwords is None:
                    return None, saw_param_dq, True
                words.extend(subwords)
            elif ansi_c and allow_sq and ch == '$' and i + 1 < n and text[i + 1] == "'":
                bufs[-1].append("$'")
                frames.append('param_ansic')
                i += 2
            elif allow_sq and ch == "'":
                bufs[-1].append("'")
                frames.append('param_squote')
                i += 1
            elif ch == '"':
                bufs[-1].append('"')
                frames.append('param_dquote')
                i += 1
            elif mode == 'param' and ch == '$' and i + 1 < n and text[i + 1] == '"':
                bufs[-1].append('$"')
                frames.append('param_dquote')
                i += 2
            else:
                bufs[-1].append(ch)
                i += 1
        else:
            if mode == 'subcmd' and ch == ')':
                flush()
                cs = case_states[-1]
                if not cs:
                    bufs.pop()
                    word_quoted.pop()
                    saw_word_part.pop()
                    frames.pop()
                    case_states.pop()
                    at_cmd_pos.pop()
                else:
                    if cs[-1] in ('in_pat', 'expect_pat_start'):
                        cs[-1] = 'in_body'
                    at_cmd_pos[-1] = True
                i += 1
            elif mode == 'paren' and len(frames) > 1 and ch == ')':
                flush()
                cs = case_states[-1]
                if not cs:
                    frames.pop()
                    case_states.pop()
                    at_cmd_pos.pop()
                    at_cmd_pos[-1] = True
                else:
                    if cs[-1] in ('in_pat', 'expect_pat_start'):
                        cs[-1] = 'in_body'
                    at_cmd_pos[-1] = True
                i += 1
            elif ch == '\\' and i + 1 < n:
                nxt = text[i + 1]
                if nxt != '\n':
                    bufs[-1].append(nxt)
                    word_quoted[-1] = True
                    saw_word_part[-1] = True
                i += 2
            elif ch == '$' and i + 1 < n and text[i + 1] == '{':
                bufs[-1].append('${')
                saw_word_part[-1] = True
                frames.append('param')
                i += 2
            elif ansi_c and ch == '$' and i + 1 < n and text[i + 1] == "'":
                word_quoted[-1] = True
                saw_word_part[-1] = True
                i, _ = _decode_ansi_c_quote(text, i + 2, bufs[-1])
            elif ansi_c and ch == '$' and i + 1 < n and text[i + 1] == '"':
                word_quoted[-1] = True
                saw_word_part[-1] = True
                frames.append('dquote')
                i += 2
            elif ch == "'":
                word_quoted[-1] = True
                saw_word_part[-1] = True
                frames.append('squote')
                i += 1
            elif ch == '"':
                word_quoted[-1] = True
                saw_word_part[-1] = True
                frames.append('dquote')
                i += 1
            elif ch == '$' and i + 1 < n and text[i + 1] == '(':
                saw_word_part[-1] = True
                bufs.append([])
                word_quoted.append(False)
                saw_word_part.append(False)
                frames.append('subcmd')
                case_states.append([])
                at_cmd_pos.append(True)
                i += 2
            elif ch == '`':
                saw_word_part[-1] = True
                if backtick_depth <= 0:
                    return None, saw_param_dq, True
                inner, i = _extract_backtick(text, i + 1, False)
                subwords = _scan_shell_words(inner, backtick_depth - 1, ansi_c=ansi_c)
                if subwords is None:
                    return None, saw_param_dq, True
                words.extend(subwords)
            elif ch == '(':
                flush()
                cs = case_states[-1]
                if cs and cs[-1] == 'expect_pat_start':
                    cs[-1] = 'in_pat'
                    at_cmd_pos[-1] = False
                else:
                    frames.append('paren')
                    case_states.append([])
                    at_cmd_pos.append(True)
                i += 1
            elif ch in ';\n&|':
                flush()
                cs = case_states[-1]
                if ch == ';' and i + 1 < n and text[i + 1] in ';&':
                    if cs and cs[-1] == 'in_body':
                        cs[-1] = 'expect_pat_start'
                    at_cmd_pos[-1] = True
                    nxt_c = text[i + 1]
                    i += 2
                    if nxt_c == ';' and i < n and text[i] == '&':
                        i += 1
                else:
                    if cs and cs[-1] == 'in_pat':
                        at_cmd_pos[-1] = False
                    else:
                        at_cmd_pos[-1] = True
                    i += 1
            elif ch in ' \t()<>':
                flush()
                i += 1
            elif ch == '$':
                nxt_p = _consume_simple_param(text, i)
                if (nxt_p > i and nxt_p < n
                        and (text[nxt_p] in ('"', "'", '\\', '`')
                             or (text[nxt_p] == '$' and nxt_p + 1 < n and text[nxt_p + 1] in ("'", '"', '(')))):
                    bufs[-1].append('${' + text[i + 1:nxt_p] + '}')
                    saw_word_part[-1] = True
                    i = nxt_p
                else:
                    bufs[-1].append(ch)
                    saw_word_part[-1] = True
                    i += 1
            else:
                bufs[-1].append(ch)
                saw_word_part[-1] = True
                i += 1
    while bufs:
        flush()
        bufs.pop()
        word_quoted.pop()
        saw_word_part.pop()
    return words, saw_param_dq, len(frames) > 1


def _scan_shell_words(
        text: str, backtick_depth: int = 4, ansi_c: bool = True,
        force_param_dq_squote: bool = False) -> Optional[List[str]]:
    """Extract shell-decoded words in O(N) time, tracking nested $(...), backticks, quotes, and ${...}."""
    words, saw_param_dq, unclosed = _scan_shell_words_pass(
        text, backtick_depth, force_param_dq_squote, ansi_c=ansi_c)
    if words is None:
        return None
    if not force_param_dq_squote and unclosed and saw_param_dq and "'" in text:
        alt_words, _, _ = _scan_shell_words_pass(text, backtick_depth, True, ansi_c=ansi_c)
        if alt_words is None:
            return None
        words.extend(alt_words)
    return words


def _tokenize_shell_command(
        command: str, max_tokens: int = 4096, ansi_c: bool = True,
        force_param_dq_squote: bool = False) -> Optional[List[_ShellToken]]:
    """Tokenize a shell command (comments already stripped) in O(N) time with quotes, $'...', and ${...}."""
    tokens: List[_ShellToken] = []
    n = len(command)
    i = 0
    while i < n:
        while i < n:
            if command[i] in ' \t':
                i += 1
            elif command[i] == '\\' and i + 1 < n and command[i + 1] == '\n':
                i += 2
            else:
                break
        if i >= n:
            break
        ch = command[i]
        if ch in ';\n&|()':
            tokens.append(_ShellToken(ch, ch, i, i + 1, True))
            i += 1
            if len(tokens) > max_tokens:
                return None
            continue
        if ch in '><':
            start = i
            if ch == '>' and i + 1 < n and command[i + 1] in ('>', '|'):
                op = command[i:i + 2]
                i += 2
            elif ch == '<' and i + 1 < n and command[i + 1] == '<':
                op = '<<'
                i += 2
            else:
                op = ch
                i += 1
            tokens.append(_ShellToken(op, op, start, i, True))
            if len(tokens) > max_tokens:
                return None
            continue
        start = i
        buf: List[str] = []
        stack: List[str] = []
        while i < n:
            ch = command[i]
            if not stack:
                if ch in ' \t\n;&|()<>':
                    break
                if ch == '\\':
                    if i + 1 < n:
                        nxt = command[i + 1]
                        if nxt != '\n':
                            buf.append(nxt)
                        i += 2
                    else:
                        return None
                elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                    buf.append('${')
                    stack.append('param')
                    i += 2
                elif ansi_c and ch == '$' and i + 1 < n and command[i + 1] == "'":
                    i, closed = _decode_ansi_c_quote(command, i + 2, buf)
                    if not closed:
                        return None
                elif ch == "'":
                    stack.append('squote')
                    i += 1
                elif ch == '"' or (ansi_c and ch == '$' and i + 1 < n and command[i + 1] == '"'):
                    stack.append('dquote')
                    i += 2 if ch == '$' else 1
                elif ch == '$':
                    nxt_p = _consume_simple_param(command, i)
                    if (nxt_p > i and nxt_p < n
                            and (command[nxt_p] in ('"', "'", '\\')
                                 or (command[nxt_p] == '$' and nxt_p + 1 < n and command[nxt_p + 1] in ("'", '"')))):
                        buf.append('${' + command[i + 1:nxt_p] + '}')
                        i = nxt_p
                    else:
                        buf.append(ch)
                        i += 1
                else:
                    buf.append(ch)
                    i += 1
                continue
            mode = stack[-1]
            if mode == 'squote':
                if ch == "'":
                    stack.pop()
                else:
                    buf.append(ch)
                i += 1
            elif mode == 'param_squote':
                buf.append(ch)
                if ch == "'":
                    stack.pop()
                i += 1
            elif mode == 'param_ansic':
                if ch == '\\' and i + 1 < n:
                    buf.append(ch)
                    buf.append(command[i + 1])
                    i += 2
                else:
                    buf.append(ch)
                    if ch == "'":
                        stack.pop()
                    i += 1
            elif mode == 'dquote':
                if ch == '"':
                    stack.pop()
                    i += 1
                elif ch == '\\' and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt in ('"', '\\', '$', '`'):
                        buf.append(nxt)
                    elif nxt != '\n':
                        buf.append('\\')
                        buf.append(nxt)
                    i += 2
                elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                    buf.append('${')
                    stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                    i += 2
                elif ch == '$':
                    nxt_p = _consume_simple_param(command, i)
                    if nxt_p > i and nxt_p < n and command[nxt_p] in ('"', '\\'):
                        buf.append('${' + command[i + 1:nxt_p] + '}')
                        i = nxt_p
                    else:
                        buf.append(ch)
                        i += 1
                else:
                    buf.append(ch)
                    i += 1
            elif mode == 'param_dquote':
                if ch == '"':
                    buf.append('"')
                    stack.pop()
                    i += 1
                elif ch == '\\' and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt != '\n':
                        buf.append('\\')
                        buf.append(nxt)
                    i += 2
                elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                    buf.append('${')
                    stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
            else:
                if ch == '}':
                    buf.append('}')
                    stack.pop()
                    i += 1
                elif ch == '\\' and i + 1 < n:
                    nxt = command[i + 1]
                    if nxt != '\n':
                        buf.append('\\')
                        buf.append(nxt)
                    i += 2
                elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                    buf.append('${')
                    if mode in ('param_dq', 'param_dq_sq'):
                        stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                    else:
                        stack.append('param')
                    i += 2
                elif ansi_c and mode in ('param', 'param_dq_sq') and ch == '$' and i + 1 < n and command[i + 1] == "'":
                    buf.append("$'")
                    stack.append('param_ansic')
                    i += 2
                elif mode in ('param', 'param_dq_sq') and ch == "'":
                    buf.append("'")
                    stack.append('param_squote')
                    i += 1
                elif ch == '"':
                    buf.append('"')
                    stack.append('param_dquote')
                    i += 1
                elif mode == 'param' and ch == '$' and i + 1 < n and command[i + 1] == '"':
                    buf.append('$"')
                    stack.append('param_dquote')
                    i += 2
                else:
                    buf.append(ch)
                    i += 1
        if stack:
            return None
        tokens.append(_ShellToken(command[start:i], ''.join(buf), start, i, False))
        if len(tokens) > max_tokens:
            return None
    return tokens


def _text_has_dot_script(text: str, depth: int = 4, is_single_word: bool = False, ansi_c: bool = True) -> bool:
    if len(text) > 65536:
        return True
    normalized = _normalize_dot_script_shell(text, strip_comments=False, ansi_c=ansi_c) if '\\\n' in text else text
    if is_single_word:
        if (_is_dot_script_or_assignment(normalized) or _word_has_param_dot_script(normalized)
                or _brace_expansion_has_dot_script(normalized)):
            return True
    words = _scan_shell_words(normalized, ansi_c=ansi_c)
    if words is None:
        return True
    for word in words:
        if (_is_dot_script_or_assignment(word) or _word_has_param_dot_script(word)
                or _brace_expansion_has_dot_script(word)):
            return True
        if ('{' in word or '}' in word or ',' in word) and any(
                _is_dot_script_or_assignment(part) or _word_has_param_dot_script(part)
                for part in _non_param_brace_parts(word)):
            return True
        if word != normalized and any(ch in word for ch in " \t\r\n'\"\\$`;&|()<>"):
            if depth > 0:
                if _text_has_dot_script(word, depth - 1, ansi_c=ansi_c):
                    return True
            elif any(ch in word for ch in "'\"\\$`"):
                return True
            else:
                subwords = _scan_shell_words(word, ansi_c=ansi_c)
                if subwords is None:
                    return True
                for subword in subwords:
                    if (_is_dot_script_or_assignment(subword) or _word_has_param_dot_script(subword)
                            or _brace_expansion_has_dot_script(subword)):
                        return True
                    if ('{' in subword or '}' in subword or ',' in subword) and any(
                            _is_dot_script_or_assignment(part) or _word_has_param_dot_script(part)
                            for part in _non_param_brace_parts(subword)):
                        return True
    return False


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


def _heredoc_has_active_substitution(body: str) -> bool:
    """Return True if an unquoted heredoc body has an unescaped $( or `."""
    n = len(body)
    i = 0
    while i < n:
        ch = body[i]
        if ch == '\\' and i + 1 < n:
            i += 2
            continue
        if ch == '`' or (ch == '$' and i + 1 < n and body[i + 1] == '('):
            return True
        i += 1
    return False


def _has_active_shell_substitution(
        command: str, ansi_c: bool = True, force_param_dq_squote: bool = False) -> bool:
    """Return True if command contains a syntactically active $(, `, <(, or >(."""
    n = len(command)
    i = 0
    stack: List[str] = []
    at_word_start = True
    while i < n:
        ch = command[i]
        if not stack:
            if at_word_start and ch == '#':
                nl = command.find('\n', i)
                if nl < 0:
                    break
                i = nl + 1
                at_word_start = True
                continue
            if ch == '\\':
                if i + 1 < n and command[i + 1] == '\n':
                    i += 2
                else:
                    i += 2
                    at_word_start = False
                continue
            if ch in ' \t\n;&|()':
                at_word_start = True
                i += 1
                continue
            if ch in ('<', '>'):
                if i + 1 < n and command[i + 1] == '(':
                    return True
                at_word_start = True
                i += 1
                continue
            if ch == '`':
                return True
            if ch == '$' and i + 1 < n and command[i + 1] == '(':
                return True
            at_word_start = False
            if ch == '$' and i + 1 < n and command[i + 1] == '{':
                stack.append('param')
                i += 2
            elif ansi_c and ch == '$' and i + 1 < n and command[i + 1] == "'":
                i, closed = _decode_ansi_c_quote(command, i + 2, [])
                if not closed:
                    return False
            elif ch == "'":
                stack.append('squote')
                i += 1
            elif ch == '"' or (ansi_c and ch == '$' and i + 1 < n and command[i + 1] == '"'):
                stack.append('dquote')
                i += 2 if ch == '$' else 1
            else:
                i += 1
            continue
        mode = stack[-1]
        if mode == 'squote':
            if ch == "'":
                stack.pop()
            i += 1
        elif mode == 'param_squote':
            if ch == "'":
                stack.pop()
            i += 1
        elif mode == 'param_ansic':
            if ch == '\\' and i + 1 < n:
                i += 2
            else:
                if ch == "'":
                    stack.pop()
                i += 1
        elif mode == 'dquote':
            if ch == '"':
                stack.pop()
                i += 1
            elif ch == '\\' and i + 1 < n:
                i += 2
            elif ch == '`' or (ch == '$' and i + 1 < n and command[i + 1] == '('):
                return True
            elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                i += 2
            else:
                i += 1
        elif mode == 'param_dquote':
            if ch == '"':
                stack.pop()
                i += 1
            elif ch == '\\' and i + 1 < n:
                i += 2
            elif ch == '`' or (ch == '$' and i + 1 < n and command[i + 1] == '('):
                return True
            elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                i += 2
            else:
                i += 1
        else:
            if ch == '}':
                stack.pop()
                i += 1
            elif ch == '\\' and i + 1 < n:
                i += 2
            elif ch == '`' or (ch == '$' and i + 1 < n and command[i + 1] == '('):
                return True
            elif mode == 'param' and ch in ('<', '>') and i + 1 < n and command[i + 1] == '(':
                return True
            elif ch == '$' and i + 1 < n and command[i + 1] == '{':
                if mode in ('param_dq', 'param_dq_sq'):
                    stack.append('param_dq_sq' if (force_param_dq_squote or _param_dq_allows_squote(command, i + 2)) else 'param_dq')
                else:
                    stack.append('param')
                i += 2
            elif ansi_c and mode in ('param', 'param_dq_sq') and ch == '$' and i + 1 < n and command[i + 1] == "'":
                stack.append('param_ansic')
                i += 2
            elif mode in ('param', 'param_dq_sq') and ch == "'":
                stack.append('param_squote')
                i += 1
            elif ch == '"':
                stack.append('param_dquote')
                i += 1
            elif mode == 'param' and ch == '$' and i + 1 < n and command[i + 1] == '"':
                stack.append('param_dquote')
                i += 2
            else:
                i += 1
    return False


_COMPOUND_CLOSERS = {'{': '}', 'if': 'fi', 'case': 'esac', 'for': 'done', 'while': 'done',
                     'until': 'done', 'select': 'done'}
_COMMAND_PREFIX_WORDS = {'then', 'do', 'else', 'elif', '!', 'time', '{', 'if', 'while', 'until'}
_WORD_END = ' \t\n;&|()<>'
_WORD_QUOTES = '"\'`$\\'


def _shell_list_items(command: str, ansi_c: bool = True,
                      heredocs_removed: bool = False) -> Optional[List[Tuple[int, int]]]:
    """Split a shell command into list items (pipelines) at outer ;, &, &&, ||, and newline.

    A single | or |& stays inside its pipeline, because the stages share data,
    and a newline after | or |& continues that pipeline. Text inside quotes,
    $(...), (...), ${...}, backquotes, and compound commands ({ ...; },
    if/fi, case/esac, for/while/until/select ... done) is never split.
    Inside $((...)), << is an arithmetic shift, not a heredoc. An esac word
    closes a case only in command position or right after the case's in.
    Return None when the scan is unsure (unbalanced text or an unquoted
    heredoc whose body is still inline), so the caller can treat the whole
    command as one item.
    """
    n = len(command)
    items: List[Tuple[int, int]] = []
    stack: List[str] = []
    start = i = 0
    pipe_open = False
    command_start = True
    case_states: List[str] = []
    while i < n:
        ch = command[i]
        mode = stack[-1] if stack else 'code'
        if pipe_open and not stack:
            # After | or |&, blank lines and comments continue the pipeline:
            # the next command is still a stage of the same pipeline.
            if ch in ' \t\n':
                i += 1
                continue
            if ch != '#':
                pipe_open = False
        if mode == 'squote':
            if ch == "'":
                stack.pop()
            i += 1
            continue
        if mode in ('arith', 'arith_paren'):
            # Arithmetic expansion: << and >> are shifts. A newline may hide a
            # heredoc body in a command substitution that only looks like
            # $((, so stay conservative there.
            if ch == '\n':
                return None
            if ch == '\\':
                i += 2
            elif ch == "'":
                stack.append('squote')
                i += 1
            elif ch == '"':
                stack.append('dquote')
                i += 1
            elif ch == '`':
                stack.append('bquote')
                i += 1
            elif command.startswith('$((', i):
                stack.append('arith')
                i += 3
            elif command.startswith('$(', i):
                stack.append('paren')
                command_start = True
                i += 2
            elif command.startswith('${', i):
                stack.append('brace')
                i += 2
            elif ch == '(':
                stack.append('arith_paren')
                i += 1
            elif ch == ')':
                if mode == 'arith_paren':
                    stack.pop()
                    i += 1
                elif command.startswith('))', i):
                    stack.pop()
                    i += 2
                else:
                    return None
            else:
                i += 1
            continue
        if mode in ('dquote', 'bquote', 'ansic'):
            if ch == '\\':
                i += 2
                continue
            if mode == 'dquote' and ch == '"':
                stack.pop()
            elif mode == 'bquote' and ch == '`':
                stack.pop()
            elif mode == 'ansic' and ch == "'":
                stack.pop()
            elif mode == 'dquote' and command.startswith('$((', i):
                stack.append('arith')
                i += 2
            elif mode == 'dquote' and ch == '$' and i + 1 < n and command[i + 1] in '({':
                stack.append('paren' if command[i + 1] == '(' else 'brace')
                command_start = command[i + 1] == '('
                i += 1
            elif mode == 'dquote' and ch == '`':
                stack.append('bquote')
            i += 1
            continue
        # Code context: top level, (...), $(...), ${...}, or a compound command.
        if ch in ' \t':
            i += 1
            continue
        if ch == '\\':
            if i + 1 < n and command[i + 1] == '\n':
                i += 2
                continue
            if mode == 'case':
                if case_states[-1] == 'need_word':
                    case_states[-1] = 'need_in'
                elif case_states[-1] == 'after_in':
                    case_states[-1] = 'body'
            command_start = False
            i += 2
            continue
        if ch == '#' and mode != 'brace' and (i == 0 or command[i - 1] in ' \t\n;&|()'):
            nl = command.find('\n', i)
            i = n if nl < 0 else nl
            continue
        if ch == '<' and command.startswith('<<', i) and not command.startswith('<<<', i):
            if not heredocs_removed:
                return None
            if mode == 'case' and case_states[-1] == 'after_in':
                case_states[-1] = 'body'
            i += 2
            command_start = False
            continue
        if mode != 'brace' and ch not in _WORD_END + _WORD_QUOTES and (i == 0 or command[i - 1] in _WORD_END):
            end = i
            while end < n and command[end] not in _WORD_END + _WORD_QUOTES:
                end += 1
            if end < n and command[end] in _WORD_QUOTES:
                # A quote, escape, or expansion follows: not a reserved word.
                if mode == 'case':
                    if case_states[-1] == 'need_word':
                        case_states[-1] = 'need_in'
                    elif case_states[-1] == 'after_in':
                        case_states[-1] = 'body'
                command_start = False
                i = end
                continue
            word = command[i:end]
            if command_start and word in _COMPOUND_CLOSERS:
                if mode == 'case' and case_states[-1] == 'after_in':
                    case_states[-1] = 'body'
                stack.append(word)
                if word == 'case':
                    case_states.append('need_word')
            elif command_start and word in _COMPOUND_CLOSERS.values():
                if not stack or _COMPOUND_CLOSERS.get(stack[-1]) != word:
                    return None
                if stack.pop() == 'case':
                    case_states.pop()
            elif word == 'esac' and mode == 'case' and case_states[-1] == 'after_in':
                # An empty case: esac right after the case's in.
                stack.pop()
                case_states.pop()
            elif word == 'in' and mode == 'case' and case_states[-1] == 'need_in':
                case_states[-1] = 'after_in'
                command_start = False
                i = end
                continue
            elif mode == 'case':
                if case_states[-1] == 'need_word':
                    case_states[-1] = 'need_in'
                elif case_states[-1] == 'after_in':
                    case_states[-1] = 'body'
            command_start = command_start and word in _COMMAND_PREFIX_WORDS
            i = end
            continue
        if mode == 'case' and ch in '\'"`$(':
            if case_states[-1] == 'need_word':
                case_states[-1] = 'need_in'
            elif case_states[-1] == 'after_in':
                case_states[-1] = 'body'
        if ch == "'":
            stack.append('squote')
        elif ch == '"':
            stack.append('dquote')
        elif ch == '`':
            stack.append('bquote')
        elif ch == '$' and i + 1 < n and command[i + 1] == "'" and ansi_c:
            stack.append('ansic')
            i += 1
        elif ch == '$' and i + 1 < n and command[i + 1] == '{':
            stack.append('brace')
            i += 1
        elif command.startswith('$((', i):
            stack.append('arith')
            i += 3
            continue
        elif ch == '$' and i + 1 < n and command[i + 1] == '(':
            stack.append('paren')
            i += 2
            command_start = True
            continue
        elif ch == '(':
            stack.append('paren')
            i += 1
            command_start = True
            continue
        elif ch == ')':
            if mode == 'case':
                # The end of a case pattern; a command follows.
                if case_states[-1] == 'after_in':
                    case_states[-1] = 'body'
                i += 1
                command_start = True
                continue
            if mode != 'paren':
                return None
            stack.pop()
        elif ch == '}' and mode == 'brace':
            stack.pop()
        elif ch in ';\n&|':
            if ch != '\n' and mode == 'case' and case_states[-1] in ('need_in', 'after_in'):
                case_states[-1] = 'body'
            command_start = True
            if ch == '|' and i + 1 < n and command[i + 1] == '|':
                if not stack:
                    items.append((start, i))
                    start = i + 2
                i += 2
                continue
            if ch == '&' and i + 1 < n and command[i + 1] == '&':
                if not stack:
                    items.append((start, i))
                    start = i + 2
                i += 2
                continue
            if ch == '|':
                # A single | or |& joins pipeline stages.
                if not stack:
                    pipe_open = True
                if i + 1 < n and command[i + 1] == '&':
                    i += 1
            elif ch == '&' and ((i and command[i - 1] in '<>') or (i + 1 < n and command[i + 1] == '>')):
                command_start = False
            elif not stack:
                items.append((start, i))
                start = i + 1
            i += 1
            continue
        command_start = False
        i += 1
    if stack:
        return None
    items.append((start, n))
    return items


def _dot_script_signal_command(
        raw_command: str, ansi_c: bool = True, force_param_dq_squote: bool = False):
    """Analyze a decoded shell command string for dot-script execution under bash or POSIX sh rules."""
    heredoc_bodies: List[Tuple[str, bool]] = []
    unwrapped = (
        _normalize_dot_script_shell(
            raw_command, strip_comments=False, ansi_c=ansi_c,
            force_param_dq_squote=force_param_dq_squote)
        if ('\\\n' in raw_command or ('<<' in raw_command and '\n' in raw_command))
        else raw_command
    )
    # Correlate dot-script text with substitutions, interpreters, pipes and
    # redirections only inside one pipeline. Analyze each outer list item on
    # its own, so an unrelated item cannot make another one uncertain.
    items = _shell_list_items(unwrapped, ansi_c=ansi_c)
    if items is not None and len(items) > 1:
        uncertain = False
        for first, last in items:
            item = unwrapped[first:last]
            if not item.strip():
                continue
            result = _dot_script_signal_command(
                item, ansi_c=ansi_c, force_param_dq_squote=force_param_dq_squote)
            if result is True:
                return True
            uncertain |= result is None
        return None if uncertain else False
    if (_has_active_shell_substitution(unwrapped, ansi_c=ansi_c, force_param_dq_squote=force_param_dq_squote)
            and _text_has_dot_script(unwrapped, ansi_c=ansi_c)):
        return None
    command = _normalize_dot_script_shell(
        raw_command, strip_comments=True, ansi_c=ansi_c,
        heredoc_bodies=heredoc_bodies, force_param_dq_squote=force_param_dq_squote)
    for body, was_quoted in heredoc_bodies:
        if not was_quoted:
            norm_body = body.replace('\\\n', '') if '\\\n' in body else body
            if _heredoc_has_active_substitution(norm_body) and _text_has_dot_script(norm_body, ansi_c=ansi_c):
                return None
    possible_dot_script = (
        _text_has_dot_script(command, ansi_c=ansi_c)
        or any(_text_has_dot_script(body, ansi_c=ansi_c) for body, _ in heredoc_bodies)
    )
    if possible_dot_script and _has_active_shell_substitution(
            command, ansi_c=ansi_c, force_param_dq_squote=force_param_dq_squote):
        return None
    tokens = _tokenize_shell_command(
        command, ansi_c=ansi_c, force_param_dq_squote=force_param_dq_squote)
    if tokens is None:
        return None if possible_dot_script else False
    safe_commands = {'echo', 'printf', 'cat', 'grep', 'head', 'tail', 'ls', 'curl', 'wget'}
    interpreters = {'node', 'nodejs', 'sh', 'ash', 'bash', 'dash', 'zsh', 'ksh', '.', 'source',
                    'python', 'python3', 'python2', 'ruby', 'perl', 'php', 'pwsh',
                    'tsx', 'ts-node', 'deno', 'bun'}
    wrapper_commands = {'command', 'exec', 'builtin', 'nohup', 'time', 'env', 'sudo', 'xargs'}
    wrapper_arg_opts = {
        'env': {'-u', '-C', '--unset', '--chdir'},
        'sudo': {'-u', '-g', '-C', '-h', '-p', '-r', '-t', '-U'},
        'xargs': {'-I', '-L', '-n', '-P', '-d', '-E', '-s'},
    }

    def group_has_interpreter(words: List[_ShellToken]) -> bool:
        idx = 0
        while idx < len(words) and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', words[idx].decoded):
            idx += 1
        while idx < len(words):
            exe = words[idx].decoded.rsplit('/', 1)[-1]
            if exe in interpreters:
                return True
            if exe not in wrapper_commands:
                return False
            idx += 1
            arg_opts = wrapper_arg_opts.get(exe, set())
            while idx < len(words):
                arg = words[idx].decoded
                if arg == '--':
                    idx += 1
                    break
                if exe == 'env' and (arg == '-S' or arg.startswith('-S') or arg.startswith('--split-string')):
                    return True
                if exe == 'env' and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', arg):
                    idx += 1
                    continue
                if arg in arg_opts:
                    idx += 2
                    continue
                if arg.startswith('-') and len(arg) > 1:
                    idx += 1
                    continue
                break
        return False

    groups: List[List[_ShellToken]] = []
    group: List[_ShellToken] = []
    skip = -1
    for index, tok in enumerate(tokens):
        if index <= skip:
            continue
        if tok.is_op and tok.decoded in ('>', '>>', '>|', '<', '<<'):
            if group and index and tokens[index - 1].end == tok.start and group[-1].raw.isdigit():
                group.pop()
            if (index + 1 < len(tokens) and tokens[index + 1].is_op and tokens[index + 1].decoded == '&'
                    and tokens[index + 1].start == tok.end):
                skip = index + 2 if (index + 2 < len(tokens) and not tokens[index + 2].is_op) else index + 1
            elif index + 1 < len(tokens) and not tokens[index + 1].is_op:
                skip = index + 1
        elif tok.is_op and tok.decoded in (';', '&', '|', '\n', '(', ')'):
            if group:
                groups.append(group)
                group = []
        else:
            group.append(tok)
    if group:
        groups.append(group)

    has_interpreter = any(group_has_interpreter(grp) for grp in groups)
    has_redir_or_pipe = any(tok.is_op and tok.decoded in ('<', '<<', '|') for tok in tokens)
    if possible_dot_script and has_interpreter and has_redir_or_pipe:
        return None
    uncertain = False

    def inspect(words: List[_ShellToken]):
        if not words:
            return False
        items = list(words)
        assignment_uncertain = False
        while items and re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', items[0].decoded):
            tok = items.pop(0)
            if _text_has_dot_script(tok.decoded.split('=', 1)[1], is_single_word=True, ansi_c=ansi_c):
                assignment_uncertain = True
        if not items:
            return None if assignment_uncertain else False
        values = [tok.decoded for tok in items]
        if _is_dot_script_path(values[0]):
            return True
        executable = values[0].rsplit('/', 1)[-1]
        plain_command = '/' not in values[0]
        if plain_command and executable in safe_commands:
            return None if assignment_uncertain else False
        if plain_command and executable in interpreters and len(values) > 1 and _is_dot_script_path(values[1]):
            return True
        if _text_has_dot_script(values[0], is_single_word=True, ansi_c=ansi_c):
            return None
        shell_code_indices = set()
        if executable in ('sh', 'ash', 'bash', 'dash', 'zsh', 'ksh'):
            j = 1
            has_c = False
            while j < len(values):
                opt = values[j]
                if opt == '--':
                    j += 1
                    break
                if opt in ('-o', '+o', '-O', '+O'):
                    j += 2
                    continue
                if re.fullmatch(r'--[A-Za-z-]+|[-+][A-Za-z]+', opt):
                    if re.fullmatch(r'-[A-Za-z]*c[A-Za-z]*', opt):
                        has_c = True
                    j += 1
                    continue
                break
            if has_c and j < len(values):
                shell_code_indices.add(j)
        elif executable == 'eval':
            start_idx = 2 if len(values) > 1 and values[1] == '--' else 1
            shell_code_indices.update(range(start_idx, len(values)))
        if any(_text_has_dot_script(value, is_single_word=(idx not in shell_code_indices), ansi_c=ansi_c)
               for idx, value in enumerate(values[1:], start=1)):
            return None
        return None if assignment_uncertain else False

    for grp in groups:
        result = inspect(grp)
        if result is True:
            return True
        uncertain |= result is None
    return None if uncertain else False


def _dot_script_signal(script):
    """Identify direct dot-script execution; return None for unclear scope."""
    if not isinstance(script, str) or len(script) > 65536:
        return None
    try:
        command = json.loads(script)
    except (TypeError, ValueError):
        return None if _text_has_dot_script(_unescape_raw_json_string(script)) else False
    if not isinstance(command, str) or len(command) > 65536:
        return None
    primary = _dot_script_signal_command(command, ansi_c=True)
    if primary is not False:
        return primary
    if '${' in command and '"' in command and "'" in command:
        dq_sq = _dot_script_signal_command(command, ansi_c=True, force_param_dq_squote=True)
        if dq_sq is not False:
            return dq_sq
    folded = command.replace('\\\n', '')
    if "$'" in folded or '$"' in folded or '$[' in folded or '((' in folded or '[' in folded:
        posix = _dot_script_signal_command(command, ansi_c=False)
        if posix is not False:
            return posix
        if '${' in command and '"' in command and "'" in command:
            return _dot_script_signal_command(command, ansi_c=False, force_param_dq_squote=True)
    return False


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
    def analyze_files(index: int, commit: Commit, rec_files) -> Tuple[List[Finding], List[Tuple[Finding, str, Tuple[str, ...], object]]]:
        rec_findings = []  # type: List[Finding]
        rec_items = []  # type: List[Tuple[Finding, str, Tuple[str, ...], object]]
        for file in rec_files:
            if not file.readable or file.content_unreadable:
                rec_findings.append(Finding(index, 'unreadable-diff', '', 0, commit.hash + ': unreadable-diff: some diff content could not be inspected'))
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
                    rec_findings.append(finding)
                    if in_scripts:
                        source = next((value for number, value in file.added if number == line), None)
                        if source is not None and re.fullmatch(r'\s*"scripts"\s*:\s*\{\s*,?\s*', source):
                            rec_items.append((finding, _normal(source), file.aliases, None))
                for line, in_scripts, source in _dependency_hooks(file.new_lines, file.old_lines):
                    if in_scripts:
                        finding = Finding(index, 'hook-added', file.path, line,
                                          '{}: hook-added: {}:{}: added dependencies lifecycle script'.format(commit.hash, path, line))
                        rec_findings.append(finding)
                        if source is not None:
                            rec_items.append((finding, _normal(source), file.aliases, None))
                    else:
                        rec_findings.append(Finding(index, 'unreadable-diff', '', 0,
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
                                rec_findings.append(finding)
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
                        rec_findings.append(finding)
                        if kind != 'unreadable-diff' and not parent_only:
                            rec_items.append((finding, _normal(value), file.aliases, identity))
            name = parts[-1]
            if file.new and _is_dot_script_name(name):
                finding = Finding(index, 'hidden-file', file.path, 0, '{}: hidden-file: {}: new file with a dot-name and a script suffix'.format(commit.hash, path))
                rec_findings.append(finding)
                rec_items.append((finding, '', file.aliases, None))
            elif file.new and file.executable and len(name) > 1 and name.startswith('.') and '.' not in name[1:]:
                # An extensionless dot-file added with mode 100755 is an
                # executable payload even without a script suffix.
                finding = Finding(index, 'hidden-file', file.path, 0, '{}: hidden-file: {}: new executable file with a dot-name'.format(commit.hash, path))
                rec_findings.append(finding)
                rec_items.append((finding, '', file.aliases, None))
        return rec_findings, rec_items

    commits_with_files = {commit.hash for commit in commits if commit.files}
    reported_patchless_merges = set()  # type: set
    for index, commit in enumerate(commits):
        if commit.merge and not commit.files and commit.hash not in commits_with_files and commit.hash not in reported_patchless_merges:
            reported_patchless_merges.add(commit.hash)
            findings.append(Finding(index, 'unreadable-diff', '', 0, commit.hash + ': unreadable-diff: merge commit has no diff content to inspect'))
        if commit.records is None:
            rec_findings, rec_items = analyze_files(index, commit, commit.files)
            findings.extend(rec_findings)
            items.extend(rec_items)
        else:
            best_findings = Counter()  # type: Counter
            finding_order = []  # type: List[Finding]
            best_items = Counter()  # type: Counter
            item_order = []  # type: List[Tuple[Finding, str, Tuple[str, ...], object]]
            for rec_files in commit.records:
                rec_findings, rec_items = analyze_files(index, commit, rec_files)
                rec_f_counts = Counter(rec_findings)
                for finding, count in rec_f_counts.items():
                    if finding not in best_findings:
                        finding_order.append(finding)
                    if count > best_findings[finding]:
                        best_findings[finding] = count
                rec_i_counts = Counter(rec_items)
                for item_entry, count in rec_i_counts.items():
                    if item_entry not in best_items:
                        item_order.append(item_entry)
                    if count > best_items[item_entry]:
                        best_items[item_entry] = count
            for finding in finding_order:
                findings.extend([finding] * best_findings[finding])
            for item_entry in item_order:
                items.extend([item_entry] * best_items[item_entry])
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
