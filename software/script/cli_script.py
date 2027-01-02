"""Chameleon port of Proxmark3 client/src/{cmdscript,scripting}.c.

Copyright (C) Proxmark3 contributors. SPDX-License-Identifier: GPL-3.0-or-later
"""
import argparse
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import cu
from cli_core import ArgumentParserNoExit, BaseCLIUnit, root
from chameleon_utils import ArgsParserError

BASE = Path(__file__).resolve().parent
SCRIPT_DIRS = {'.lua': BASE / 'luascripts', '.py': BASE / 'pyscripts'}
script = root.subgroup('script', 'Lua and Python scripting')


def resolve_script(name):
    path = Path(name).expanduser()
    for suffix, directory in SCRIPT_DIRS.items():
        if path.suffix and path.suffix.lower() != suffix:
            continue
        candidate = path if path.suffix else path.with_suffix(suffix)
        # Never let the working directory shadow a bundled script by name.
        if name == path.name:
            candidate = directory / candidate
        if candidate.is_file():
            return candidate.absolute()
    raise ArgsParserError(f'Script not found: {name}. Use script list or an explicit .lua/.py path.')


def run_python(path, params):
    argv, search_path = sys.argv, sys.path
    try:
        sys.argv = [str(path), *params]
        sys.path = [str(path.parent), *search_path]
        runpy.run_path(str(path), run_name='__main__')
    except SystemExit as exc:
        if exc.code not in (0, None):
            raise ArgsParserError(f'{path.name} exited: {exc.code}') from exc
    finally:
        sys.argv, sys.path = argv, search_path


def run_lua(path, params):
    lua = shutil.which('lua')
    if not lua:
        raise ArgsParserError('Lua unavailable: install the lua interpreter on PATH.')
    bridge = BASE / 'lualibs' / 'console.lua'
    command = [lua, str(bridge), str(path), *params]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            for line in proc.stdout:
                # A request can follow ordinary Lua output without a newline.
                text, marker, request = line.partition(b'\x00CU:')
                if text:
                    print(text.decode('utf-8', 'replace'), end='', flush=True)
                if not marker:
                    continue
                operation, _, text = request.decode().rstrip('\r\n').partition(':')
                if operation == 'console':
                    result = cu.console(text)
                elif operation == 'prompt':
                    try:
                        result = input(text)
                    except EOFError:
                        result = None
                else:
                    raise ValueError(f'Unknown CU operation: {operation}')
                data = result.encode() if result is not None else b''
                size = len(data) if result is not None else -1
                proc.stdin.write(str(size).encode() + b'\n' + data)
                proc.stdin.flush()
            if proc.wait():
                raise ArgsParserError(f'{path.name} exited with status {proc.returncode}')
        finally:
            if proc.poll() is None:
                proc.kill()


@script.command('list')
class ScriptList(BaseCLIUnit):
    def args_parser(self):
        parser = ArgumentParserNoExit()
        parser.description = 'List available Lua and Python scripts'
        return parser

    def on_exec(self, args):
        for suffix, directory in SCRIPT_DIRS.items():
            for path in sorted(directory.glob('*')):
                if path.is_file() and path.suffix.lower() == suffix:
                    print(path.name)


@script.command('run')
class ScriptRun(BaseCLIUnit):
    quoted_args = True

    def args_parser(self):
        parser = ArgumentParserNoExit()
        parser.description = 'Execute a trusted local Lua or Python script (not sandboxed)'
        parser.add_argument('filename', help='Bundled name or explicit script path')
        parser.add_argument('params', nargs=argparse.REMAINDER, help='Arguments passed to the script')
        return parser

    def on_exec(self, args):
        try:
            path = resolve_script(args.filename)
            runner = run_lua if path.suffix.lower() == '.lua' else run_python
            with cu._session(self.dispatch):
                runner(path, args.params)
        except KeyboardInterrupt:
            raise ArgsParserError('Script interrupted') from None
        except (OSError, ValueError) as exc:
            raise ArgsParserError(f'{args.filename}: {exc}') from exc