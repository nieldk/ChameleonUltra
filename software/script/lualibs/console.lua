-- Bootstrap the Chameleon Ultra Lua session.
local function directory(path)
    return path:match('^(.*[/\\])')
end

package.path = directory(arg[0]) .. '?.lua;' .. directory(arg[1]) .. '?.lua;' .. package.path
arg[0] = table.remove(arg, 1)
assert(loadfile(arg[0]))()