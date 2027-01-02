"""Chameleon Ultra scripting API shared by Python and Lua."""
import builtins
import sys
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


@contextmanager
def _visible_prompts():
    """Send input() prompts to the terminal while stdout is captured."""
    ask, terminal = builtins.input, sys.stdout

    def prompt(text=''):
        with redirect_stdout(terminal):
            return ask(text)

    builtins.input = prompt
    try:
        yield
    finally:
        builtins.input = ask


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
    with _visible_prompts(), redirect_stdout(StringIO()) as output:
        dispatch(command.strip())
    return output.getvalue()
