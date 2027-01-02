# Chameleon Ultra CLI

UV is used for package management. Please consider using uv too. https://docs.astral.sh/uv/

## Chameleon scripting

At the CLI prompt, try these offline examples:

```text
script list
script run hello.py "Hello from CU"
script run hello.lua "Hello from CU"
```

Python uses the CLI's interpreter. Lua requires `lua` on `PATH`. Only run
trusted scripts: neither language is sandboxed. See the [scripting guide](../docs/scripting.md)
for script paths, arguments, output capture and interactive input.