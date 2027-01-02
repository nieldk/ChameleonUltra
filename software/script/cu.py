"""Chameleon Ultra scripting API shared by Python and Lua."""
from contextlib import contextmanager, redirect_stdout
from contextvars import ContextVar
from io import StringIO

_dispatch = ContextVar('cu_dispatch', default=None)


@contextmanager
def _session(dispatch):
    token = _dispatch.set(dispatch)
    try:
        yield
    finally:
        _dispatch.reset(token)


def console(command: str) -> str:
    """Run one Chameleon CLI command on the active session and return stdout."""
    dispatch = _dispatch.get()
    if dispatch is None:
        raise RuntimeError('No active Chameleon script session')
    tokens = command.split()
    if not tokens or any(c in command for c in '\r\n\0'):
        raise ValueError('Expected one non-empty command')
    if tokens[0] in ('exit', 'e', 'q', 'quit') or tokens[:2] == ['script', 'run']:
        raise ValueError('Scripts cannot exit the CLI or launch another script')
    with redirect_stdout(StringIO()) as output:
        dispatch(command.strip())
    return output.getvalue()