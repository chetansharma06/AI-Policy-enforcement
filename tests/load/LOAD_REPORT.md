# Load test report

Status: not executed in this workspace. The k6 scenario is ready and includes a
100 requests/second sustained stage and a p95 gateway latency threshold of
150 ms.

Targets:

| Metric | Target | Measured |
|---|---:|---:|
| Sustained rate | 100 req/s | Pending |
| PDP p95 | <50 ms | Pending |
| Gateway overhead p95 | <150 ms | Pending |
| Lost decision logs | 0 | Pending |
| Hash chain valid | Yes | Pending |

Run the scenario, compare the k6 summary and `/api/v1/decisions/verify-chain`,
and replace the pending values with measured evidence.
