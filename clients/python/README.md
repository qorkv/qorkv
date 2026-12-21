# QorKV Python Client (`qorkv-client`)

Zero-dependency Python 3.9+ RESP2/3 client for **QorKV** (*Core Key-Value Engine*).

```bash
pip install qorkv-client
```

```python
from qorkv import QorkvClient

with QorkvClient("127.0.0.1", 6381, tenant="acme:app", token="secret") as qor:
    qor.set("hello", "world", ex=300)
    print(qor.get("hello"))
```

Documentation: https://qorkv.com/docs#sdk-py
