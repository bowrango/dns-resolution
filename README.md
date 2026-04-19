# DNS Resolution

recursive and iterative DNS resolver against a fake hierarchy
(root, TLD, and authoritative servers simulated locally on `127.0.0.1`).

## Usage

Run the fake hierarchy in one terminal, exercise the resolvers in another.

Start the fake DNS servers (leave running; `Ctrl-C` to stop):
```
python3 run_fake_dns.py
```

Run the tester or a single lookup:
```
python3 tester.py                                    # full test suite
python3 dns_lookup.py alpha.test                     # one domain, both resolvers
python3 dns_lookup.py alias.test --mode iterative    # pick one resolver
```

Available domains are listed in `tests/domains.txt`.

## Implementation

Return the IPv4 address as a string, or `None` on failure.
```
def recursive_resolve(name: str, recursive_server: str) -> str | None
def iterative_resolve(name: str, root_server: str) -> str | None
```

**Recursive**: send a single query with recursion enabled; the server does the walk on your behalf.
**Iterative**: start at the root, follow NS referrals (the glue IP of the next server is always in the additional section), and repeat until you get an A record.
**CNAME**: restart resolution with the canonical name; re-query the recursive server for the recursive case, restart from the root for the iterative case.

The hierarchy uses UDP, class IN only, A / NS / CNAME records only, no name compression, and exactly one question per query. Packet format: RFC 1035.
