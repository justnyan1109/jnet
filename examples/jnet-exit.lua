return {
  identity = "/var/lib/jnet/exit.id",
  listen = 7500,
  seconds = 0,
  tun = {
    name = "jnet0",
    mtu = 65000,
    exit_secret = "replace-with-a-long-random-secret",
    exit_allow = {},
    exit_deny = {},
  },
  api = {
    http = "127.0.0.1:7600",
    unix = "/run/jnet-exit.sock",
    token = "change-me",
  },
}
