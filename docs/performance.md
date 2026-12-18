# Scan cost baseline

Run `python scripts/benchmark_scan.py --buckets 1000 10000` to reproduce the synthetic S3 inventory benchmark. It exercises the current scanner logic with in-memory responses and counts calls. It excludes network latency, retries, AWS rate limits, and the other services.

Measured on 2026-12-18 in this workspace:

| Buckets | Discovered resources | API calls | Local elapsed time |
| ---: | ---: | ---: | ---: |
| 1,000 | 5,000 | 4,001 | 0.0090 s |
| 10,000 | 50,000 | 40,001 | 0.0637 s |

S3 inventory makes four per-bucket calls plus one list call. At large account scale, network requests and rate limiting are the likely constraints. The in-memory processing cost is small in this benchmark. Before adding concurrency or caching, measure a real account or LocalStack load test with request duration and retry counts, then set a rate and freshness target.
