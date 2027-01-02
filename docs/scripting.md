# Lua and Python scripting

Run scripts from the Chameleon Ultra CLI to reuse its commands and current
device connection. Scripts run on your computer, not on the Chameleon.
**Run only scripts you trust.** Both languages can access local files and
issue commands with the same permissions as the CLI.

## Try it offline

After [setting up the client](../README.md#client), start it from the repository root:

```sh
python3 software/script/chameleon_cli_main.py --no-connect
```

Python scripts use the CLI's interpreter. For Lua scripts, make sure `lua -v`
works in the shell that starts the CLI. You don't need Lua to run Python scripts.

At the CU prompt, enter:

```text
script list
script run hello.py "Hello from CU"
script run hello.lua "Hello from CU"
```

Both examples use `rem`, an offline command that prints a timestamp followed
by `remark: Hello from CU`. For a command that needs hardware, connect with
`hw connect` first. The script does not need to open a second connection.

## Find and run a script

| Command | What it does |
| --- | --- |
| `script list` | Lists scripts in the bundled [Lua](../software/script/luascripts/) and [Python](../software/script/pyscripts/) directories. |
| `script run hello` | Searches for `hello.lua` first, then `hello.py`. Use the extension to choose explicitly. |
| `script run ./example.py` | Runs a local file relative to the directory where you started the CLI. A bare name only searches bundled scripts. |
| `script run "./my scripts/example.lua" "two words"` | Passes `two words` as one argument. Absolute paths also work. |
| `script run -h` | Shows the runner's help. After a filename, `-h` is passed to the script instead. |

The CLI splits commands at semicolons and newlines before parsing script
arguments. Avoid those characters even inside quoted paths or arguments.

On Windows, backslashes in script paths and arguments are kept as typed.

## Write a script

`cu.console(command)` runs one [CLI command](command.md) and returns its
printed text, including any diagnostics. It does not echo the text or return
a success flag. Print the result to display it, or inspect it in your script.
Output arrives when the command finishes, so long attacks stay silent until then.
Confirmation questions still appear on the terminal and wait for your answer.
Commands run by scripts do not train the command suggester.
The binding rejects blank commands, `exit` and its aliases, and nested `script run` calls.

### Python

Save this as `example.py` and run `script run ./example.py "first run"`:

```python
import sys
import cu

label = sys.argv[1] if len(sys.argv) > 1 else 'ready'
print(cu.console('rem ' + label), end='')
```

`sys.argv[0]` is the script path. User arguments start at `sys.argv[1]`.
Use Python's `input()` for interactive questions. Python runs in the CLI
process, so changes to shared modules or the working directory can persist.

### Lua

Save this as `example.lua` and run `script run ./example.lua "first run"`:

```lua
local cu = require('cu')
local label = arg[1] or cu.prompt('Label: ')
if not label or label == '' then return end
io.write(cu.console('rem ' .. label))
```

`arg[0]` is the script path. User arguments start at `arg[1]`. Omit the
argument to try the prompt. `cu.prompt()` returns an empty string on Enter
and `nil` at end of input. Don't use `io.read()` here: the Lua subprocess
uses standard input to receive replies from the CLI.

## Troubleshooting

- **Script not found:** check `script list` for the bundled filename or use
  `./` for a file in your working directory.
- **Lua unavailable:** ensure the interpreter is named `lua` and is on `PATH`.
- **No active Chameleon script session:** run the script with `script run`
  inside the CU client rather than starting it directly with Python or Lua.