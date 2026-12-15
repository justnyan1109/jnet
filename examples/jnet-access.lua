return {
  identity = "/var/lib/jnet/access.id",
  listen = 7500,
  peers = { "203.0.113.10:7500" },
  seconds = 0,
  tun = {
    name = "jnet0",
    mtu = 65000,
    install_routes = true,
  },
  api = {
    http = "127.0.0.1:7600",
    unix = "/run/jnet-access.sock",
    token = "change-me",
  },
}
