-- Experimental Lua launcher for jnet.
-- C data-plane daemons stay separate; this script only dispatches commands
-- and will grow config/policy/rules modules without rebuilding C.

local args = arg or {}
local command = args[1]

local function usage()
  print([[usage: jnet-lua COMMAND [ARGS...]

commands:
  version                 print launcher version
  config ...              check/show/generate a Lua config (via jnet CLI)
  tun | daemon | run      run jnet-daemon with ARGS
  stack                   run jnet-stack with ARGS
  attach                  run jnet-attach with ARGS
  socks                   run jnet-socks with ARGS
  ctl                     run jnetctl with ARGS
  identity ...            manage identity (via jnet CLI)
  crypto ...              crypto self-tests (via jnet CLI)
  stun ...                STUN lookup (via jnet CLI)
  route ...               overlay route setup (via jnet CLI)
  mesh | node | sim ...   developer tools (via jnet CLI)

examples:
  jnet-lua config gen jnet.lua
  jnet-lua config check --config jnet.lua
  jnet-lua tun --config jnet.lua --seconds 5
  jnet-lua stack --config jnet.lua --seconds 5]])
end

local function tail(from)
  local out = {}
  for i = from, #args do
    out[#out + 1] = args[i]
  end
  return out
end

local function exec(prog, ...)
  local rc = jnet.exec(prog, ...)
  os.exit(rc or 1)
end

if command == nil or command == "help" or command == "--help" or
   command == "-h" then
  usage()
  return
elseif command == "version" or command == "--version" or command == "-V" then
  print("jnet " .. jnet.version() .. " (lua launcher, " .. jnet.platform() .. ")")
  return
elseif command == "tun" or command == "daemon" or command == "run" then
  exec("jnet-daemon", table.unpack(tail(2)))
elseif command == "stack" then
  exec("jnet-stack", table.unpack(tail(2)))
elseif command == "attach" then
  exec("jnet-attach", table.unpack(tail(2)))
elseif command == "socks" then
  exec("jnet-socks", table.unpack(tail(2)))
elseif command == "ctl" then
  exec("jnetctl", table.unpack(tail(2)))
elseif command == "config" or command == "identity" or command == "crypto" or
       command == "stun" or command == "route" or command == "mesh" or
       command == "node" or command == "sim" or command == "-genconf" then
  -- Transitional fallback: the existing C CLI already uses the Lua config
  -- loader on this branch. Commands move into Lua modules incrementally.
  exec("jnet", command, table.unpack(tail(2)))
else
  io.stderr:write("jnet-lua: unknown command " .. tostring(command) .. "\n")
  usage()
  os.exit(2)
end
