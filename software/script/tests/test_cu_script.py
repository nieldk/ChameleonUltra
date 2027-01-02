import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cu
from chameleon_cli_main import ChameleonCLI, split_quoted


class ScriptTests(unittest.TestCase):
    def setUp(self):
        with patch('chameleon_cli_main.CommandSuggester'):
            self.cli = ChameleonCLI()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def execute(self, command):
        with redirect_stdout(io.StringIO()) as output:
            self.cli.exec_cmd(command)
        return output.getvalue()

    def test_list_and_python_example(self):
        scripts = self.execute('script list')
        self.assertIn('hello.py', scripts)
        self.assertIn('hello.lua', scripts)
        self.assertIn('remark: Hello from Python', self.execute('script run hello.py'))

    def test_python_session(self):
        path = self.folder / 'sample script.py'
        path.write_text('import sys, cu\nassert sys.argv[1:] == ["a b", "-h"]\n'
                        'print(cu.console("rem shared"), end="")\n')
        with patch('chameleon_cli_unit.RootRem.on_exec', autospec=True) as rem:
            rem.side_effect = lambda unit, args: print('called')
            self.assertEqual(self.execute(f'script run "{path}" "a b" -h'), 'called\n')
            self.assertIs(rem.call_args.args[0].device_com, self.cli.device_com)

    def test_failure_cleanup(self):
        path = self.folder / 'stop.py'
        path.write_text('raise SystemExit(4)')
        argv, search = sys.argv, sys.path
        self.assertIn('exited: 4', self.execute(f'script run {path}'))
        self.assertIs(sys.argv, argv)
        self.assertIs(sys.path, search)
        with self.assertRaises(RuntimeError):
            cu.console('rem stale')
        self.assertIn('remark: alive', self.execute('rem alive'))

    def test_windows_paths(self):
        line = r'script run C:\a\b.py "C:\my dir\" #x'
        self.assertEqual(split_quoted(line, windows=True),
                         ['script', 'run', r'C:\a\b.py', 'C:\\my dir\\', '#x'])
        self.assertEqual(split_quoted(r'run my\ file', windows=False), ['run', 'my file'])

    def test_prompt_visible(self):
        path = self.folder / 'ask.py'
        path.write_text('import cu\nassert cu.console("rem x") == "yes\\n"\n')

        def ask(text=''):
            print(text, end='')
            return 'yes'

        with patch('chameleon_cli_unit.RootRem.on_exec', lambda unit, args: print(input('Lock? '))), \
                patch('builtins.input', ask):
            self.assertEqual(self.execute(f'script run {path}'), 'Lock? ')
            self.assertIs(input, ask)

    def test_suggester_ignores_scripted_commands(self):
        path = self.folder / 'loop.py'
        path.write_text('import cu\nfor _ in range(5): cu.console("rem x")\n')
        self.execute(f'script run {path}')
        self.cli.suggester.record.assert_called_once()
        self.assertEqual(self.cli.suggester.record.call_args.args[0], 'script run')

    def test_missing_lua(self):
        with patch('cli_script.shutil.which', return_value=None):
            self.assertIn('Lua unavailable', self.execute('script run hello'))

    @unittest.skipUnless(shutil.which('lua'), 'lua not installed')
    def test_lua_prompt(self):
        path = self.folder / 'prompt.lua'
        path.write_text('''local cu = require('cu')
            local answer = cu.prompt('Name: ')
            if answer == nil then print('EOF')
            elseif answer == '' then print('blank')
            else io.write(cu.console('rem ' .. answer)) end
        ''')
        for answer, expected in [('café', 'remark: café'), ('', 'blank'), (EOFError(), 'EOF')]:
            with self.subTest(answer=answer), patch('builtins.input', side_effect=[answer]) as prompt:
                self.assertIn(expected, self.execute(f'script run "{path}"'))
                prompt.assert_called_once_with('Name: ')

    @unittest.skipUnless(shutil.which('lua'), 'lua not installed')
    def test_lua_failure_cleanup(self):
        path = self.folder / 'stop.lua'
        path.write_text('os.exit(4)')
        self.assertIn('exited with status 4', self.execute(f'script run "{path}"'))
        self.assertIn('remark: alive', self.execute('rem alive'))

    @unittest.skipUnless(shutil.which('lua'), 'lua not installed')
    def test_lua(self):
        self.assertIn('remark: Hello from Lua', self.execute('script run hello'))
        path = self.folder / 'sample.lua'
        path.write_text('''local cu = require('cu')
            assert(arg[1] == 'a b' and arg[2] == '-h')
            assert(require('getopt').getopt)
            io.write('prefix:')
            assert(cu.console('rem café'):find('café'))
            io.write(cu.console('rem second'))
        ''', encoding='utf-8')
        output = self.execute(f'script run "{path}" "a b" -h')
        self.assertTrue(output.startswith('prefix:'))
        self.assertNotIn('café', output)
        self.assertIn('remark: second', output)