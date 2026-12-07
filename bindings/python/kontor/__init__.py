"""Kontor for Python: a device's domain, and SQL on it.

    import kontor
    with kontor.open("/home/me/.kontor") as k:
        k.run("INSERT INTO shop.customers VALUES ($1, $2, $3)", 1, "ada@example.com", "UK")
        answer = k.run("SELECT email FROM shop.customers WHERE id = $1", 1)
        print(answer.columns, answer.rows)

Set the device up with the `kontor` program first. Values are None, bool,
int, float, str and bytes; values of other SQL types come back as str, and
go in as str that the statement casts, as in `CAST($1 AS DATE)`.
"""

from dataclasses import dataclass

from . import kontor_ffi as _ffi

__all__ = ["Answer", "Domain", "Error", "Keystore", "Said", "command", "open"]


class Error(Exception):
    """Why a statement, or opening the domain, failed."""


@dataclass
class Answer:
    """What a statement did: its columns, its rows, and how many rows it changed."""

    columns: list
    rows: list
    changed: int


def _cell(v):
    if v is None:
        return _ffi.Cell.NULL()
    if isinstance(v, bool):
        return _ffi.Cell.BOOL(v)
    if isinstance(v, int):
        return _ffi.Cell.INT(v)
    if isinstance(v, float):
        return _ffi.Cell.FLOAT(v)
    if isinstance(v, str):
        return _ffi.Cell.TEXT(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return _ffi.Cell.BYTES(bytes(v))
    raise TypeError(f"Kontor takes None, bool, int, float, str or bytes, not {type(v).__name__}")


def _value(c):
    return None if c.is_NULL() else c.value


class Domain:
    """A device's domain, open. Any thread may use it."""

    def __init__(self, inner):
        self._inner = inner

    def run(self, sql, *params):
        """Runs one statement, with values for $1, $2 and so on."""
        cells = [_cell(p) for p in params]
        if self._inner is None:
            raise Error("the domain is closed")
        try:
            a = self._inner.run(sql, cells)
        except _ffi.KontorError.Failed as e:
            raise Error(e.reason) from None
        return Answer(a.columns, [[_value(c) for c in r] for r in a.rows], a.changed)

    def online(self):
        """Whether the node could be reached when the domain was opened."""
        if self._inner is None:
            raise Error("the domain is closed")
        return self._inner.online()

    def close(self):
        """Closes the domain."""
        self._inner = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Keystore:
    """Where a device keeps its secrets, if not in files in its directory.

    Subclass it with `load(name) -> bytes` (empty if nothing was stored) and
    `replace(name, secrets)`. Names are "device", "roots" and "delegation".
    """

    def load(self, name):
        raise NotImplementedError

    def replace(self, name, secrets):
        raise NotImplementedError


class _Keys(_ffi.Keystore):
    """A Keystore, as UniFFI calls it: its failures become KontorError."""

    def __init__(self, keys):
        self._keys = keys

    def load(self, name):
        try:
            return bytes(self._keys.load(name))
        except Exception as e:
            raise _ffi.KontorError.Failed(str(e)) from None

    def replace(self, name, secrets):
        try:
            self._keys.replace(name, bytes(secrets))
        except Exception as e:
            raise _ffi.KontorError.Failed(str(e)) from None


@dataclass
class Said:
    """What a command wrote: its output, and its warnings."""

    out: bytes
    warnings: str


def command(dir, *args, input=b"", keystore=None):
    """Runs a command of the `kontor` program on the device in `dir`.

    For instance `command(dir, "key", "--log", "example.com/alice")`, or
    `command(dir, "add", "member", input=application)`. This is how an
    application sets a device up without the program.
    """
    keys = None if keystore is None else _Keys(keystore)
    try:
        s = _ffi.command(str(dir), [str(a) for a in args], bytes(input), keys)
    except _ffi.KontorError.Failed as e:
        raise Error(e.reason) from None
    return Said(s.out, s.warnings)


def open(dir, keystore=None):
    """Opens the domain of the device in `dir`, which the `kontor` program
    (or `command`) set up, with its secrets in `keystore` if given."""
    try:
        if keystore is None:
            return Domain(_ffi.Domain.open(str(dir)))
        return Domain(_ffi.Domain.open_with(str(dir), _Keys(keystore)))
    except _ffi.KontorError.Failed as e:
        raise Error(e.reason) from None
