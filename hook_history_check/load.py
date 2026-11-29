from typing import Callable, Optional


class InputError(Exception):
    pass


def decode_text(data: bytes) -> str:
    if len(data) > 8388608:
        raise InputError('input is too large')
    try:
        return data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise InputError('input is not valid UTF-8')


def _read_bytes(path: str, limit: int) -> bytes:
    with open(path, 'rb') as stream:
        return stream.read(limit)


def read_text(path: str, read_bytes: Optional[Callable[[str, int], bytes]] = None) -> str:
    try:
        return decode_text((read_bytes or _read_bytes)(path, 8388609))
    except OSError:
        raise InputError('cannot read input')
