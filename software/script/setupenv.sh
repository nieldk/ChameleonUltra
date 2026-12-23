#!/usr/bin/env bash
# Set up (or refresh) the ChameleonUltra CLI venv: BLE (bleak) + plotting.
# Source it to keep the venv active in your shell:   source ./setupenv.sh
# Run it to just build/refresh the venv:             ./setupenv.sh
# Flags:  --force  reinstall all packages (ignore the pip cache)

_cu_setupenv() {
    # Path of this script, whether sourced or executed, in bash or zsh.
    local self="${BASH_SOURCE[0]:-$0}"
    local dir; dir="$(cd "$(dirname "$self")" && pwd)" || return 1
    local venv="$dir/.venv"
    local force=0
    [ "$1" = "--force" ] && force=1

    local host; host="$(uname -m)"           # arm64 on Apple Silicon

    # Pick an interpreter that matches the host arch AND is a version PyQt5 can
    # run on. PyQt5 (the plot/BLE Qt stack) crashes at QApplication() on Python
    # 3.14+, so cap at 3.13. A wrong-arch pick would bus-error instead.
    local py="" py_alt="" alt_why="" c a v vmaj vmin
    for c in python3.13 python3.12 python3.11 \
             /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 \
             python3 /usr/bin/python3; do
        command -v "$c" >/dev/null 2>&1 || continue
        a="$("$c" -c 'import platform;print(platform.machine())' 2>/dev/null)" || continue
        v="$("$c" -c 'import sys;print("%d %d"%sys.version_info[:2])' 2>/dev/null)" || continue
        vmaj="${v% *}"; vmin="${v#* }"
        if [ "$a" != "$host" ]; then
            [ -z "$py_alt" ] && { py_alt="$c"; alt_why="$a"; }
            continue
        fi
        if [ "$vmaj" != 3 ] || [ "$vmin" -gt 13 ] || [ "$vmin" -lt 9 ]; then
            [ -z "$py_alt" ] && { py_alt="$c"; alt_why="python $vmaj.$vmin"; }
            continue
        fi
        py="$c"; break
    done
    if [ -z "$py" ]; then
        echo "setupenv: no suitable python (need $host Python 3.9-3.13; PyQt5 crashes on 3.14+)."
        [ -n "$py_alt" ] && echo "setupenv: closest was $py_alt ($alt_why)."
        echo "setupenv: install one:  brew install python@3.13"
        return 1
    fi
    echo "setupenv: python $py ($host, $vmaj.$vmin)"

    # Rebuild a venv built with the wrong arch or a PyQt5-incompatible python.
    if [ -d "$venv" ]; then
        local va vv
        va="$("$venv/bin/python3" -c 'import platform;print(platform.machine())' 2>/dev/null)"
        vv="$("$venv/bin/python3" -c 'import sys;print(sys.version_info[1])' 2>/dev/null)"
        if [ "$va" != "$host" ] || [ -z "$vv" ] || [ "$vv" -gt 13 ] || [ "$vv" -lt 9 ]; then
            echo "setupenv: existing venv (arch $va, py 3.$vv) unsuitable, rebuilding"
            rm -rf "$venv"; force=1
        fi
    fi
    if [ ! -d "$venv" ]; then
        echo "setupenv: creating venv"
        "$py" -m venv "$venv" || return 1
        force=1
    fi

    # Activate (persists only when this script is sourced).
    # shellcheck disable=SC1091
    . "$venv/bin/activate" || return 1

    # A stray Homebrew-Qt path can hijack the plugin/dylib lookup; clear them so
    # only pip's self-contained PyQt5 is used.
    unset QT_PLUGIN_PATH DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH

    local cache=()
    [ "$force" = 1 ] && cache=(--no-cache-dir)
    echo "setupenv: installing dependencies"
    python3 -m pip install -q --upgrade pip "${cache[@]}" || return 1
    python3 -m pip install -q "${cache[@]}" -r "$dir/requirements.txt" || return 1
    # BLE transport (bleak) + plot backends. Always --no-cache-dir: these ship
    # compiled code, and a stale wrong-arch wheel is exactly what bus-errors.
    # Pin the Qt stack: PyQt5 bindings and their PyQt5-Qt5 runtime must match, or
    # QGraphicsView crashes (a mismatched newer Qt runtime segfaults on plot).
    # pyqtgraph is pure Python; 0.13.x is the stable line (0.14 is new).
    local qt_pins=(PyQt5==5.15.11 PyQt5-Qt5==5.15.11 pyqtgraph==0.13.7)
    python3 -m pip install -q --no-cache-dir bleak matplotlib "${qt_pins[@]}" || return 1

    # Point Qt at PyQt5's bundled plugins so the plot backend finds the macOS
    # "cocoa" platform plugin (the "could not find ... in ''" error otherwise).
    local qt_pp
    qt_pp="$(python3 -c 'import PyQt5,os
b=os.path.dirname(PyQt5.__file__)
for c in ("Qt5/plugins","Qt/plugins"):
 p=os.path.join(b,c)
 if os.path.isdir(os.path.join(p,"platforms")):
  print(p);break' 2>/dev/null | head -1)"
    if [ -n "$qt_pp" ]; then
        export QT_QPA_PLATFORM_PLUGIN_PATH="$qt_pp"
        local act="$venv/bin/activate"
        if [ -f "$act" ] && ! grep -q 'cu-setupenv-qt' "$act" 2>/dev/null; then
            printf '\n# cu-setupenv-qt\nunset QT_PLUGIN_PATH DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH\nexport QT_QPA_PLATFORM_PLUGIN_PATH="%s"\n' "$qt_pp" >> "$act"
        fi
    fi

    # Verify the compiled imports in a subprocess so a crash is reported here,
    # not as a bare bus error inside the CLI. Non-zero exit = crash or missing.
    if python3 -c 'import bleak' 2>/dev/null; then :; else
        echo "setupenv: WARNING bleak import failed; BLE will not work"
    fi
    if python3 -c 'import PyQt5.QtWidgets, pyqtgraph, matplotlib' 2>/dev/null; then
        echo "setupenv: plot deps OK"
    else
        echo "setupenv: WARNING plot deps did not import cleanly (rc=$?)."
        echo "setupenv: run 'source ./setupenv.sh --force' for a clean reinstall."
    fi

    echo "setupenv: ready ($(python3 -c 'import platform;print(platform.machine())')).  python3 chameleon_cli_main.py"
    return 0
}

# Detect sourced vs executed so an error never closes the user's terminal.
_cu_sourced=0
if [ -n "${ZSH_EVAL_CONTEXT:-}" ]; then
    case "$ZSH_EVAL_CONTEXT" in *:file*) _cu_sourced=1 ;; esac
elif [ -n "${BASH_SOURCE:-}" ]; then
    [ "${BASH_SOURCE[0]}" != "$0" ] && _cu_sourced=1
fi

_cu_setupenv "$@"
_cu_rc=$?

if [ "$_cu_sourced" = 1 ]; then
    [ "$_cu_rc" = 0 ] || echo "setupenv: failed (rc=$_cu_rc)"
else
    if [ "$_cu_rc" = 0 ]; then
        echo "setupenv: run 'source \"$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)/.venv/bin/activate\"' to use it in this shell"
    fi
    exit $_cu_rc
fi
