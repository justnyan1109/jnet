-- Basic diagnostics for the Lua launcher.
local M = {}

local function check_binaries()
  local names = { "jnet", "jnet-daemon", "jnet-stack", "jnet-attach",
                  "jnetctl", "jnet-socks" }
  local missing = 0

  print("bindir: " .. jnet.bindir())
  for _, name in ipairs(names) do
    local path = jnet.which(name)
    if path ~= nil then
      print(string.format("binary %-12s ok   %s", name, path))
    else
      print(string.format("binary %-12s missing", name))
      missing = missing + 1
    end
  end
  return missing
end

function M.run(args)
  local config_path = nil
  local i = 1

  while i <= #args do
    if args[i] == "--config" and args[i + 1] ~= nil then
      config_path = args[i + 1]
      i = i + 2
    else
      io.stderr:write("doctor: unknown argument " .. tostring(args[i]) .. "\n")
      return 2
    end
  end

  print(string.format("jnet %s (%s)", jnet.version(), jnet.platform()))
  local failed = check_binaries()
  if jnet.which("ip") == nil and jnet.platform() ~= "windows" then
    print("warning: iproute2 'ip' not found; route/TUN rules may fail")
  end
  if config_path ~= nil then
    local ok, err = jnet.config.check(config_path)
    if ok then
      print("config: ok " .. config_path)
    else
      print("config: FAILED " .. tostring(err))
      failed = failed + 1
    end
  end
  if failed > 0 then
    print(string.format("doctor: %d issue(s)", failed))
    return 1
  end
  print("doctor: ok")
  return 0
end

return M
