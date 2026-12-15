return {
  identity = "/var/lib/jnet/stack.id",
  listen = 7501,
  peers = { "203.0.113.10:7500" },
  seconds = 0,
  socks = "127.0.0.1:1080",
  api = {
    http = "127.0.0.1:7601",
    unix = "/run/jnet-stack.sock",
    token = "change-me",
  },
}
