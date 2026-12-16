-- Experimental Lua launcher for jnet.
-- C data-plane daemons stay separate; CLI, config frontend and OS rules live
-- in Lua modules next to this script and can be changed without rebuilding C.

local script = jnet.script_path():gsub("\\", "/")
local script_dir = script:match("^(.*)/[^/]*$") or "."
package.path = script_dir .. "/?.lua;" .. script_dir .. "/?/init.lua;" ..
               package.path

local args = arg or {}
local command = args[1]

local function tail(from)
  local out = {}
  for i = from, #args do
    out[#out + 1] = args[i]
  end
  return out
end

local function usage()
  print([[usage: jnet-lua COMMAND [ARGS...]

commands:
  version                 print launcher version
  config ...              check/show/generate a Lua config
  rules ...               plan/apply/down declarative OS rules
  doctor                  check installed binaries and config
  tun | daemon | run      run jnet-daemon with ARGS
  stack                   run jnet-stack with ARGS
  attach                  run jnet-attach with ARGS
  socks                   run jnet-socks with ARGS
  ctl                     run jnetctl with ARGS
  identity ...            manage identity (transitional C CLI)
  crypto ...              crypto self-tests (transitional C CLI)
  stun ...                STUN lookup (transitional C CLI)
  route ...               overlay route setup (transitional C CLI)
  mesh | node | sim ...   developer tools (transitional C CLI)

examples:
  jnet-lua config gen jnet.lua
  jnet-lua config check --config jnet.lua
  jnet-lua rules plan --config jnet.lua
  jnet-lua doctor --config jnet.lua
  jnet-lua tun --config jnet.lua --seconds 5
  jnet-lua stack --config jnet.lua --seconds 5]])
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
  print("jnet " .. jnet.version() .. " (lua launcher, " ..
        jnet.platform() .. ")")
  return
elseif command == "config" then
  os.exit(require("jnet.config").run(tail(2)))
elseif command == "-genconf" then
  local ok, err = jnet.config.gen("-", true)
  if not ok then
    io.stderr:write("config: " .. tostring(err) .. "\n")
    os.exit(1)
  end
  os.exit(0)
elseif command == "rules" then
  os.exit(require("jnet.rules").run(tail(2)))
elseif command == "doctor" then
  os.exit(require("jnet.doctor").run(tail(2)))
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
elseif command == "identity" or command == "crypto" or
       command == "stun" or command == "route" or command == "mesh" or
       command == "node" or command == "sim" then
  -- Transitional fallback: the existing C CLI still owns these commands.
  exec("jnet", command, table.unpack(tail(2)))
else
  io.stderr:write("jnet-lua: unknown command " .. tostring(command) .. "\n")
  usage()
  os.exit(2)
end
