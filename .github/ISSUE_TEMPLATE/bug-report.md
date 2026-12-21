---
name: Bug report
about: Something does not work as expected
---

- fpta version:
- Distribution and version:
- What you did:
- What you expected:
- What happened:

Log, if there is one (remove user and host names):

```
journalctl --user -u fptad.service -n 50 --no-pager
```

Do not attach files from `/var/lib/fpta`, credential IDs or fingerprint data.
Report vulnerabilities privately on the Security tab, not here.
