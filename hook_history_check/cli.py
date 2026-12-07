import sys
from typing import BinaryIO, List, Optional, TextIO
from .analyze import analyze
from .history import parse_history
from .load import InputError, decode_text, read_text
from .report import render


def main(argv: List[str], stdout: TextIO, stderr: TextIO, stdin: Optional[BinaryIO] = None) -> int:
    try:
        if len(argv) != 1:
            raise InputError('expected one FILE argument')
        if argv[0] != '-' and argv[0].startswith('-'):
            raise InputError('unknown option')
        if argv[0] == '-':
            if stdin is None:
                raise InputError('cannot read input')
            try:
                text = decode_text(stdin.read(8388609))
            except OSError:
                raise InputError('cannot read input')
        else:
            text = read_text(argv[0])
        commits = parse_history(text)
        output, code = render(commits, analyze(commits))
        stdout.write(output)
        return code
    except InputError as error:
        stderr.write('error: {}\n'.format(error))
        return 2


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer)
