# Python client for the jnet API

No third-party dependencies. This is a control/status client for the local
HTTP/Unix API, not a data-plane binding.

```python
from jnet_api import Client

api = Client(http="127.0.0.1:7600", token="secret")
print(api.status())
for peer in api.peers()["peers"]:
    print(peer["id"], peer["rtt_ms"])
print(api.metrics())
```

From the shell:

```sh
python3 bindings/python/jnet_api.py --http 127.0.0.1:7600 --token secret status
python3 bindings/python/jnet_api.py --unix /run/jnet.sock --token secret peers
python3 bindings/python/jnet_api.py --http 127.0.0.1:7600 --token secret metrics
python3 bindings/python/jnet_api.py --http 127.0.0.1:7600 --token secret \
  add-peer 203.0.113.10:7500
```

The token can also be set with `JNET_API_TOKEN`; the endpoint can be set with
`JNET_API_HTTP` or `JNET_API_UNIX`.
