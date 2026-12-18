# Load test

The k6 workload is mixed to exercise the platform's expected outcome distribution:

- 70% allow
- 15% redacted
- 10% deny
- 5% tool calls

Run against a seeded API:

```powershell
k6 run tests/load/k6.js
```

Set `BASE_URL`, `DEMO_TOKEN`, and `DEMO_USER_ID` as needed.

After the run, call `GET /api/v1/decisions/verify-chain` and export any decision
window for verification. Record measured p95, gateway overhead, lost-log count,
and bottlenecks in `tests/load/LOAD_REPORT.md`.
