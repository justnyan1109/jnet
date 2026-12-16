# Exit-узлы и доступ

Exit — узел, который выпускает трафик в обычный интернет. Клиент отправляет
весь IPv4 на exit, exit делает NAT.

## Клиент

```sh
jnet tun --connect exit.example:7500 --tun jnet0 \
  --exit <exit-node-id>
```

В конфиге:

```lua
return {
  tun = {
    name = "jnet0",
    mtu = 65000,
    exit = "<exit-node-id>",
  },
}
```

## Exit-узел

Exit должен уметь:

- принимать входящие соединения;
- иметь маршрут в интернет;
- включить IP forwarding и NAT.

Пример для Linux:

```sh
sysctl -w net.ipv4.ip_forward=1
iptables -A FORWARD -i jnet0 -o eth0 -j ACCEPT
iptables -A FORWARD -i eth0 -o jnet0 -m conntrack \
  --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
```

Имя интерфейса (`eth0`/`ens3`) зависит от сервера.

## Закрыть exit

По умолчанию exit открыт для всех, кто может до него дойти. Это удобно для
теста и плохо для сервиса.

### Разрешить только свои

```sh
jnet tun --listen 7500 --tun jnet0 \
  --exit-allow <client-id-1> \
  --exit-allow <client-id-2>
```

Если allow-список не пуст, разрешены только перечисленные узлы.

### Запретить плохие

```sh
jnet tun --listen 7500 --tun jnet0 \
  --exit-deny <bad-id>
```

Deny имеет приоритет над allow.

### Общий секрет

```sh
# exit
jnet tun --listen 7500 --tun jnet0 \
  --exit-secret 'long-random-secret' \
  --exit-allow <client-id>

# client
jnet tun --connect exit.example:7500 --tun jnet0 \
  --exit <exit-node-id> \
  --exit-secret 'long-random-secret'
```

Секрет не передаётся в открытом виде: клиент присылает доказательство,
привязанное к своему node id. Exit проверяет и отвечает подтверждением.

В конфиге:

```lua
return {
  tun = {
    exit_secret = "long-random-secret",
    exit_allow = { "<client-id>" },
    exit_deny = {},
  },
}
```

## Что видит exit

- что клиент отправляет трафик;
- куда по IP идёт трафик;
- сколько трафика.

Exit **не видит** содержимое, если оно защищено TCP/TLS выше. Но метаданные
видны. Для сокрытия маршрута нужен onion/mixnet-слой, а не просто exit.

## Ограничения

- exit — это точка доверия для интернет-трафика;
- нужен NAT и forwarding;
- обе стороны должны использовать один секрет;
- allow/deny — локальная политика, не глобальная репутация.

Пример: [`../../examples/jnet-exit.lua`](../../examples/jnet-exit.lua).
