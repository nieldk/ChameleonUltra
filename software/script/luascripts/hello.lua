local cu = require('cu')
local message = #arg > 0 and table.concat(arg, ' ') or 'Hello from Lua'
io.write(cu.console('rem ' .. message))