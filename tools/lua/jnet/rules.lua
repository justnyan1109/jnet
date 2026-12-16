-- Declarative high-level OS rules planner for the Lua launcher.
--
-- Config section (returned by the Lua config, ignored by C daemons):
--
--   system = {
--     tun = {
--       manage = false,           -- Linux only; normally the daemon creates TUN
--       name = "jnet0",
--       mtu = 1280,
--       up = true,
--       addresses = { "600::1/7" },
--     },
--     routes = {
--       { action = "replace", family = "inet6", prefix = "600::/7", dev = "jnet0" },
--     },
--     firewall = {
--       backend = "auto",         -- auto | iptables | netsh
--       rules = {
--         { action = "allow", direction = "in", proto = "tcp",
--           port = 7500, comment = "jnet tcp" },
--       },
--       tcp_ports = { 7500 },     -- shorthand for allow in tcp
--       udp_ports = { 7602 },     -- shorthand for allow in udp
--     },
--   }
--
-- Lua only plans/applies high-level steps through argv arrays (no shell
-- interpolation). Never put Lua on the packet path: daemons keep C rules.

local M = {}

local function fail(fmt, ...)
  error(string.format(fmt, ...), 0)
end

local function shell_quote(s)
  if s:match("^[%w%._/:=%+,-]+$") then
    return s
  end
  return "'" .. s:gsub("'", "'\\''") .. "'"
end

local function cmd_to_string(argv)
  local out = {}
  for i = 1, #argv do
    out[#out + 1] = shell_quote(tostring(argv[i]))
  end
  return table.concat(out, " ")
end

local function check_token(value, what)
  if type(value) ~= "string" or value == "" or
     value:match("[%s;\"'`$\\|&<>]") or value:sub(1, 1) == "-" then
    fail("rules: bad %s", what)
  end
  return value
end

local function check_port(value)
  if type(value) == "number" then
    if value < 1 or value > 65535 or value % 1 ~= 0 then
      fail("rules: port out of range")
    end
    return string.format("%d", value)
  end
  if type(value) == "string" and
     (value:match("^%d+$") or value:match("^%d+%-%d+$")) then
    local first, last = value:match("^(%d+)%-?(%d*)$")
    first = tonumber(first)
    last = last ~= "" and tonumber(last) or first
    if first < 1 or last > 65535 or first > last then
      fail("rules: port out of range")
    end
    return value
  end
  fail("rules: bad port")
end

local function check_cidr(value)
  if type(value) ~= "string" or
     not value:match("^[%x%.:/]+$") then
    fail("rules: bad source")
  end
  return value
end

local function normalize_rule(rule)
  if type(rule) ~= "table" then
    fail("rules: firewall rule must be a table")
  end
  local action = rule.action or "allow"
  if action ~= "allow" and action ~= "deny" then
    fail("rules: bad firewall action")
  end
  local direction = rule.direction or "in"
  if direction == "input" then direction = "in" end
  if direction == "output" then direction = "out" end
  if direction ~= "in" and direction ~= "out" then
    fail("rules: bad firewall direction")
  end
  local proto = rule.proto or "tcp"
  if proto ~= "tcp" and proto ~= "udp" and proto ~= "any" then
    fail("rules: bad firewall proto")
  end
  local port = nil
  if rule.port ~= nil then
    if proto == "any" then
      fail("rules: port requires tcp or udp")
    end
    port = check_port(rule.port)
  end
  local source = rule.source and check_cidr(rule.source) or nil
  local family = rule.family or "inet"
  if family ~= "inet" and family ~= "inet6" and family ~= "both" then
    fail("rules: bad firewall family")
  end
  local comment = rule.comment
  if comment ~= nil then
    if type(comment) ~= "string" or #comment > 200 or
       comment:match("[%c]") then
      fail("rules: bad firewall comment")
    end
  end
  return {
    action = action, direction = direction, proto = proto, port = port,
    source = source, family = family, comment = comment,
  }
end

local function rule_name(rule, index)
  local dir = rule.direction == "in" and "in" or "out"
  local proto = rule.proto
  local port = rule.port and ("-" .. rule.port:gsub("-", "_")) or ""
  return string.format("jnet-%s-%s%s-%s-%d", proto, dir, port, rule.action,
                       index)
end

local function iptables_steps(rule)
  local steps = {}
  local families = rule.family == "both" and { "inet", "inet6" } or
                   { rule.family }
  local chain = rule.direction == "in" and "INPUT" or "OUTPUT"
  for _, family in ipairs(families) do
    local bin = family == "inet6" and "ip6tables" or "iptables"
    local spec = {}
    if rule.proto ~= "any" then
      spec[#spec + 1] = "-p"
      spec[#spec + 1] = rule.proto
    end
    if rule.source ~= nil then
      spec[#spec + 1] = "-s"
      spec[#spec + 1] = rule.source
    end
    if rule.port ~= nil then
      if rule.proto == "tcp" then
        spec[#spec + 1] = "--dport"
      else
        spec[#spec + 1] = "--dport"
      end
      spec[#spec + 1] = rule.port
    end
    if rule.comment ~= nil then
      spec[#spec + 1] = "-m"
      spec[#spec + 1] = "comment"
      spec[#spec + 1] = "--comment"
      spec[#spec + 1] = rule.comment
    end
    local target = rule.action == "allow" and "ACCEPT" or "DROP"
    local add = { bin, "-I", chain, "1" }
    local del = { bin, "-D", chain }
    for _, s in ipairs(spec) do
      add[#add + 1] = s
      del[#del + 1] = s
    end
    add[#add + 1] = "-j"
    add[#add + 1] = target
    del[#del + 1] = "-j"
    del[#del + 1] = target
    steps[#steps + 1] = {
      description = string.format("firewall %s %s %s", family, rule.action,
                                  rule.proto),
      check = { bin, "-C", chain },
      argv = add,
      undo = del,
    }
    -- Fill -C arguments: iptables -C CHAIN <spec> -j TARGET
    for _, s in ipairs(spec) do
      steps[#steps].check[#steps[#steps].check + 1] = s
    end
    steps[#steps].check[#steps[#steps].check + 1] = "-j"
    steps[#steps].check[#steps[#steps].check + 1] = target
  end
  return steps
end

local function netsh_steps(rule, index)
  local name = rule_name(rule, index)
  local dir = rule.direction == "in" and "in" or "out"
  local action = rule.action == "allow" and "allow" or "block"
  local proto
  if rule.proto == "tcp" then
    proto = "TCP"
  elseif rule.proto == "udp" then
    proto = "UDP"
  else
    proto = "any"
  end
  local add = { "netsh", "advfirewall", "firewall", "add", "rule",
                "name=" .. name, "dir=" .. dir, "action=" .. action,
                "protocol=" .. proto, "profile=any" }
  if rule.proto ~= "any" then
    if rule.direction == "in" then
      add[#add + 1] = "localport=" .. (rule.port or "any")
    else
      add[#add + 1] = "remoteport=" .. (rule.port or "any")
    end
  end
  if rule.source ~= nil then
    if rule.direction == "in" then
      add[#add + 1] = "remoteip=" .. rule.source
    else
      add[#add + 1] = "localip=" .. rule.source
    end
  end
  local del = { "netsh", "advfirewall", "firewall", "delete", "rule",
                "name=" .. name }
  return {
    {
      description = string.format("firewall %s %s %s", rule.action,
                                  rule.proto, rule.port or "-"),
      pre = del,
      argv = add,
      undo = del,
    },
  }
end

local function plan_firewall(system, platform)
  local fw = system.firewall
  if fw == nil then
    return {}
  end
  if type(fw) ~= "table" then
    fail("rules: system.firewall must be a table")
  end
  local rules = {}
  for _, rule in ipairs(fw.rules or {}) do
    rules[#rules + 1] = normalize_rule(rule)
  end
  for _, port in ipairs(fw.tcp_ports or {}) do
    rules[#rules + 1] = normalize_rule({ proto = "tcp", port = port })
  end
  for _, port in ipairs(fw.udp_ports or {}) do
    rules[#rules + 1] = normalize_rule({ proto = "udp", port = port })
  end
  local backend = fw.backend or "auto"
  if backend == "auto" then
    backend = platform == "windows" and "netsh" or "iptables"
  end
  if backend ~= "iptables" and backend ~= "netsh" then
    fail("rules: unsupported firewall backend %s", tostring(backend))
  end
  local steps = {}
  for _, rule in ipairs(rules) do
    local generated
    if backend == "netsh" then
      generated = netsh_steps(rule, #steps + 1)
    else
      generated = iptables_steps(rule)
    end
    for _, step in ipairs(generated) do
      steps[#steps + 1] = step
    end
  end
  return steps
end

local function plan_routes(system)
  local steps = {}
  if system.routes == nil then
    return steps
  end
  if type(system.routes) ~= "table" then
    fail("rules: system.routes must be a table")
  end
  for _, route in ipairs(system.routes) do
    if type(route) ~= "table" then
      fail("rules: route must be a table")
    end
    local action = route.action or "replace"
    if action ~= "replace" and action ~= "add" and action ~= "del" then
      fail("rules: bad route action")
    end
    local family = route.family or "inet6"
    if family ~= "inet" and family ~= "inet6" then
      fail("rules: bad route family")
    end
    local prefix = route.prefix
    if type(prefix) ~= "string" or not prefix:match("^[%x%.:/]+$") then
      fail("rules: bad route prefix")
    end
    local dev = route.dev and check_token(route.dev, "route dev") or nil
    local via = route.via and check_token(route.via, "route via") or nil
    if dev == nil and via == nil then
      fail("rules: route needs dev or via")
    end
    local args = { "ip", family == "inet6" and "-6" or "-4", "route",
                   action, prefix }
    if dev ~= nil then
      args[#args + 1] = "dev"
      args[#args + 1] = dev
    end
    if via ~= nil then
      args[#args + 1] = "via"
      args[#args + 1] = via
    end
    local undo = nil
    if action ~= "del" then
      undo = { "ip", family == "inet6" and "-6" or "-4", "route", "del",
               prefix }
      if dev ~= nil then
        undo[#undo + 1] = "dev"
        undo[#undo + 1] = dev
      end
    end
    steps[#steps + 1] = {
      description = string.format("route %s %s %s", family, action, prefix),
      argv = args,
      undo = undo,
      linux_only = true,
    }
  end
  return steps
end

local function plan_tun(system)
  local steps = {}
  local tun = system.tun
  if tun == nil or not tun.manage then
    return steps
  end
  if type(tun) ~= "table" then
    fail("rules: system.tun must be a table")
  end
  local name = check_token(tun.name or "jnet0", "tun name")
  local mtu = tun.mtu or 1280
  if type(mtu) ~= "number" or mtu < 1280 or mtu > 65535 or mtu % 1 ~= 0 then
    fail("rules: tun mtu out of range")
  end
  local up = tun.up
  if up == nil then up = true end
  if type(up) ~= "boolean" then
    fail("rules: tun.up must be boolean")
  end
  steps[#steps + 1] = {
    description = "tun create " .. name,
    argv = { "ip", "tuntap", "add", "dev", name, "mode", "tun" },
    undo = { "ip", "tuntap", "del", "dev", name, "mode", "tun" },
    linux_only = true,
  }
  steps[#steps + 1] = {
    description = "tun mtu " .. mtu,
    argv = { "ip", "link", "set", "dev", name, "mtu", tostring(mtu) },
    undo = nil,
    linux_only = true,
  }
  if up then
    steps[#steps + 1] = {
      description = "tun up " .. name,
      argv = { "ip", "link", "set", "dev", name, "up" },
      undo = { "ip", "link", "set", "dev", name, "down" },
      linux_only = true,
    }
  end
  for _, addr in ipairs(tun.addresses or {}) do
    if type(addr) ~= "string" or not addr:match("^[%x%.:/]+$") then
      fail("rules: bad tun address")
    end
    local fam = addr:find(":", 1, true) and "-6" or "-4"
    steps[#steps + 1] = {
      description = "tun address " .. addr,
      argv = { "ip", fam, "addr", "add", addr, "dev", name },
      undo = { "ip", fam, "addr", "del", addr, "dev", name },
      linux_only = true,
    }
  end
  return steps
end

function M.plan(system, platform)
  local steps = {}
  local function append(list)
    for _, s in ipairs(list) do
      steps[#steps + 1] = s
    end
  end
  append(plan_tun(system))
  append(plan_routes(system))
  append(plan_firewall(system, platform))
  for _, step in ipairs(steps) do
    if step.linux_only and platform ~= "linux" then
      fail("rules: step '%s' is only supported on linux",
           step.description)
    end
  end
  return steps
end

local function print_plan(steps)
  for _, step in ipairs(steps) do
    print("# " .. step.description)
    print(cmd_to_string(step.argv))
  end
end

local function load_system(path)
  local cfg, err = jnet.config.eval(path)
  if not cfg then
    return nil, err
  end
  if cfg.system == nil then
    return {}, cfg
  end
  if type(cfg.system) ~= "table" then
    return nil, "system must be a table"
  end
  return cfg.system, cfg
end

local function run_steps(steps, reverse, no_rollback, dry_run)
  local done = {}
  if dry_run then
    local list = {}
    if reverse then
      for i = #steps, 1, -1 do
        if steps[i].undo ~= nil then
          list[#list + 1] = { description = "undo " .. steps[i].description,
                              argv = steps[i].undo }
        end
      end
    else
      for i = 1, #steps do
        list[#list + 1] = steps[i]
      end
    end
    print_plan(list)
    return 0
  end
  if reverse then
    for i = #steps, 1, -1 do
      local step = steps[i]
      if step.undo ~= nil then
        local rc = jnet.exec(table.unpack(step.undo))
        if rc ~= 0 then
          io.stderr:write("rules: undo failed: " ..
                          step.description .. "\n")
        end
      end
    end
    return 0
  end
  for _, step in ipairs(steps) do
    if step.pre ~= nil then
      jnet.exec(table.unpack(step.pre))
    end
    local rc = jnet.exec(table.unpack(step.argv))
    if rc ~= 0 then
      io.stderr:write("rules: failed: " .. step.description ..
                      " (exit " .. tostring(rc) .. ")\n")
      if not no_rollback then
        for i = #done, 1, -1 do
          if done[i].undo ~= nil then
            jnet.exec(table.unpack(done[i].undo))
          end
        end
      end
      return 1
    end
    done[#done + 1] = step
  end
  return 0
end

local function usage()
  io.stderr:write([[usage: jnet [lua] rules plan|apply|down --config PATH [--dry-run] [--platform linux|windows]

commands:
  plan    print planned steps (no execution)
  apply   execute steps (rollback on failure unless --no-rollback)
  down    undo steps (firewall delete, routes/tun remove)
]])
end

function M.run(args)
  local action, path, dry_run, no_rollback, platform = nil, nil, false,
        false, nil
  local i = 1
  while i <= #args do
    local a = args[i]
    if a == "--config" and args[i + 1] ~= nil then
      path = args[i + 1]
      i = i + 2
    elseif a == "--dry-run" then
      dry_run = true
      i = i + 1
    elseif a == "--no-rollback" then
      no_rollback = true
      i = i + 1
    elseif a == "--platform" and args[i + 1] ~= nil then
      platform = args[i + 1]
      i = i + 2
    elseif action == nil and (a == "plan" or a == "apply" or a == "down") then
      action = a
      i = i + 1
    else
      io.stderr:write("rules: unknown argument " .. tostring(a) .. "\n")
      return 2
    end
  end
  if action == nil or path == nil then
    usage()
    return 2
  end
  if platform == nil then
    platform = jnet.platform()
  end
  if platform ~= "linux" and platform ~= "windows" then
    io.stderr:write("rules: unknown platform " .. tostring(platform) .. "\n")
    return 2
  end
  if action == "apply" and platform ~= jnet.platform() then
    io.stderr:write("rules: --platform is only allowed for plan/down\n")
    return 2
  end
  local system, err = load_system(path)
  if system == nil then
    io.stderr:write("rules: config: " .. tostring(err) .. "\n")
    return 1
  end
  local ok, steps = pcall(M.plan, system, platform)
  if not ok then
    io.stderr:write(tostring(steps) .. "\n")
    return 1
  end
  if action == "plan" then
    print_plan(steps)
    return 0
  end
  if action == "down" then
    return run_steps(steps, true, false, dry_run)
  end
  return run_steps(steps, false, no_rollback, dry_run)
end

return M
