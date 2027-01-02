local cu = {}

local function request(operation, text)
    assert(not text:find('[\r\n%z]'), 'expected one line')
    io.stdout:write('\0CU:', operation, ':', text, '\n')
    io.stdout:flush()
    local size = assert(tonumber(io.stdin:read('*l')), 'CLI disconnected')
    if size == -1 then return nil end
    if size == 0 then return '' end
    return assert(io.stdin:read(size))
end

function cu.console(command)
    return request('console', command)
end

function cu.prompt(message)
    return request('prompt', message)
end

return cu