-- Lua config CLI: check/show/gen (the daemons use the same Lua config).
local M = {}

local function usage()
  io.stderr:write("usage: jnet config check|show --config PATH\n" ..
                  "       jnet config gen [PATH] [--force]\n")
end

function M.run(args)
  local action, path, force = nil, nil, false
  local i = 1

  while i <= #args do
    local a = args[i]
    if (a == "--config" or a == "--out") and args[i + 1] ~= nil then
      path = args[i + 1]
      i = i + 2
    elseif a == "--force" then
      force = true
      i = i + 1
    elseif action == nil and (a == "check" or a == "show" or
                              a == "gen" or a == "generate") then
      action = a
      i = i + 1
    elseif path == nil and action ~= nil and
           (action == "gen" or action == "generate") then
      path = a
      i = i + 1
    else
      io.stderr:write("config: unknown argument " .. tostring(a) .. "\n")
      return 2
    end
  end

  if action == "gen" or action == "generate" then
    local out = path or "-"
    local ok, err = jnet.config.gen(out, force)
    if not ok then
      io.stderr:write("config: " .. tostring(err) .. "\n")
      return 1
    end
    if out ~= "-" then
      io.stderr:write("wrote " .. out .. "\n")
    end
    return 0
  end

  if action == nil or path == nil then
    usage()
    return 2
  end

  if action == "check" then
    local ok, err = jnet.config.check(path)
    if not ok then
      io.stderr:write("config: " .. tostring(err) .. "\n")
      return 1
    end
    print("ok " .. path)
    return 0
  end

  if action == "show" then
    local ok, err = jnet.config.show(path)
    if not ok then
      io.stderr:write("config: " .. tostring(err) .. "\n")
      return 1
    end
    return 0
  end

  usage()
  return 2
end

return M
