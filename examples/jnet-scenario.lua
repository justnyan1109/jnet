-- In-process two-node scenario: `jnet -c examples/jnet-scenario.lua --seconds 30`
-- Identities are generated on first run and saved next to the current dir.
-- Use `classic = true` (or JNET_CRYPTO=classic) if ML-DSA-65 is unavailable.

-- Start live simulation of these real nodes in the same process:
-- open http://127.0.0.1:7600 while the scenario is running.
jnet.sim{ listen = "127.0.0.1:7600", web_root = "docs/sim" }

local a = jnet.instance{
  name = "a",
  identity = "scenario-a.id",
  listen = 7510,
  bind_any = false,
  socks = "127.0.0.1:11080",
  api = { http = "127.0.0.1:17610" },
}

local b = jnet.instance{
  name = "b",
  identity = jnet.identity{ path = "scenario-b.id" },
  listen = 7511,
  bind_any = false,
}

-- Start another SOCKS proxy on instance b (userspace netstack is shared
-- between proxies of the same instance).
b:socks("127.0.0.1:11081")

-- Connect the two in-process nodes over loopback.
a:connect("127.0.0.1", 7511)

print("a=" .. a:node() .. " ipv6=" .. tostring(a:ipv6()))
print("b=" .. b:node() .. " ipv6=" .. tostring(b:ipv6()))
