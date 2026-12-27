# GoWaf Service Load Testing Report

## Service Overview
- **Base Image:** Alpine 3.20
- **Go Version:** v1.23
- **CPU Allocation:** 1 vCPU
- **Memory Allocation:** 1 GB
- **Redis Configuration:** 1 vCPU, 1 GB Memory (if using Redis driver)

## Load Testing Configuration
- **Testing Tool:** k6
- **Target File:** Font file in WOFF2 format
- **File Size:** 113.35 KB

### k6 Load Testing Configuration
#### Test Stages
| **Stage** | **Duration** | **Target VUs** |
|-----------|--------------|-----------------|
| Stage 1   | 1 minute     | 1000            |
| Stage 2   | 30 seconds   | 3000            |
| Stage 3   | 1 minute     | 0               |

#### Request Parameters
| **Header**            | **Value**          |
|----------------------|--------------------|
| Connection           | keep-alive         |
| Accept-Encoding      | gzip               |

## Load Test Results

| **Metric**                     | **Redis Driver**                | **Memory Driver**               | **File Driver**                 | **Best Result**                |
|--------------------------------|---------------------------------|---------------------------------|---------------------------------|---------------------------------|
| Execution Duration              | 2m 30s                          | 2m 30s                          | 2m 30s                          | All Equal                      |
| Total VUs                       | 3000                            | 3000                            | 3000                            | All Equal                      |
| Total Iterations Completed       | 41,906                          | 44,352                          | 42,612                          | Memory Driver                  |
| Interrupted Iterations          | 0                               | 0                               | 0                               | All Equal                      |
| Data Received                   | 4.9 GB                          | 5.1 GB                          | 4.9 GB                          | Memory Driver                  |
| Data Sent                       | 7.0 MB                          | 7.4 MB                          | 7.1 MB                          | Memory Driver                  |
| Average Throughput              | 32 MB/s                         | 34 MB/s                         | 33 MB/s                         | Memory Driver                  |
| Total HTTP Requests             | 41,906                          | 44,352                          | 42,612                          | Memory Driver                  |
| Average Request Duration        | 20.6 ms                         | 18.39 ms                       | 19.52 ms                       | Memory Driver                  |
| Minimum Request Duration        | 640 µs                          | 639 µs                          | 647 µs                          | Memory Driver                  |
| Median Request Duration         | 3.27 ms                         | 3.1 ms                          | 3.19 ms                         | Memory Driver                  |
| Maximum Request Duration        | 9.91 ms                         | 9.7 ms                          | 11.44 ms                       | Memory Driver                  |
| 90th Percentile                | 6.12 ms                         | 5.76 ms                         | 5.9 ms                          | Memory Driver                  |
| 95th Percentile                | 167.7 ms                        | 163.11 µs                       | 166.72 µs                       | Memory Driver                  |
| Average Iteration Duration      | 277.51 ms                       | 294.11 ms                       | 282.57 ms                       | Redis Driver                   |
| Maximum Iteration Duration      | 2993 ms                         | 3000 ms                         | 2994 ms                         | Redis Driver                   |

---

## Conclusion
The load tests conducted using the Redis, Memory, and File drivers demonstrate that the service can efficiently handle high traffic loads with 3000 virtual users. The Memory driver consistently outperformed the others in most metrics, while the Redis driver showed the best average and maximum iteration durations.

# Detection

Measured on 2026-12-27 with `cmd/wafbench` ([bench/README.md](bench/README.md)). Everything below comes from applications, sites and attack lists that were kept apart: neither the rules nor the classifier were tuned on them, and this split was run once. All numbers are for `WAF_PROTECT_BODY=true`, without any learning on the site.

| | Requests | Keyword matcher (before) | Scoring (now) | nginx with ModSecurity, OWASP CRS 4.32 |
|---|---|---|---|---|
| **Ordinary requests that were blocked** | | | | |
| WordPress | 3213 | 8.59% | 1.00% | 17.52% |
| WordPress, visitors with a Microsoft Clarity cookie | 392 | 100% | 2.04% | 9.69% |
| Drupal | 1664 | 1.68% | 1.32% | 3.55% |
| phpMyAdmin | 224 | 9.82% | 9.82% | 13.84% |
| Addresses crawled from popular sites | 9974 | 0.22% | 0.03% | 0.33% |
| Texts chosen to confuse a WAF (gotestwaf, mgm) | 367 | 4.90% | 2.18% | 12.53% |
| **Attacks that got through** | | | | |
| mgm web attack payloads | 73924 | 85.78% | 9.27% | 6.92% |
| WordPress CVEs (nuclei templates) | 705 | 35.60% | 4.82% | 3.83% |
| gotestwaf, OWASP set | 502 | 87.65% | 29.48% | 64.34% |

With `WAF_PROTECT_BODY=false` the scoring engine misses 54.63%, 26.38% and 72.51% of these attacks (before: 92.89%, 48.23% and 96.41%) and blocks 0.72% of the WordPress requests (before: 0.50%, but every visitor with the Clarity cookie).

## Recent CVEs

`wafbench cve` sends the 2026 templates of nuclei from CVE-2026-109000 on, which is October and later. A CVE counts as stopped when its chain breaks. Rules were written while reading the templates below 125000. The rest was measured first and read afterwards, with `WAF_PROTECT_BODY=true`:

| Attack visible in the request (injection, traversal, upload and so on) | Keyword matcher (before) | Scoring alone | With the checks for recent CVEs |
|---|---|---|---|
| CVE-2026-125000 and later, not read before | 7 of 23 | 13 of 23 | 13 of 23, now 15 |
| CVE-2026-109000 to 124999, read | 10 of 39 | 19 of 39 | 28 of 39 |

So the scoring engine is what helps against holes that nobody has seen yet. The added checks close the kind of hole they were written for and did nothing measurable for the unseen ones. The step from 13 to 15 came from two rules written after the measurement.

With `WAF_PROTECT_BODY=false` it is 6, 10 and 10 of the 23, and 5, 12 and 15 of the 39.

Another 79 CVEs look like ordinary use, mostly missing permission checks. 3 of them are stopped, before it was 4. No WAF without a rule for that one plugin sees them. Update.

The rules did not cost ordinary requests: a second run of the table above, with them, blocked exactly the same ones. It missed 4.11% of the WordPress CVEs instead of 4.82%, but some of those templates had been read by then, so the table keeps the first number.

After learning, simulated with six networks and five rounds of the same kind of traffic and judged on the half that was not learned from:

| | Blocked before | Blocked after | Attacks stopped in exactly the excused fields |
|---|---|---|---|
| WordPress | 0.87% | 0.19% | 94.8%, then 89.6% |
| Drupal | 1.20% | 0.24% | 94.8%, then 94.8% |
| phpMyAdmin | 7.27% | 0% | 94.8%, then 84.4% |

One round of traffic is hardly enough to learn from: WordPress went to 0.44%, the others stayed nearly the same.

The check takes about 90 µs for a WordPress request on one core, and the keyword matcher took 143 µs.

How to read this:

- The ordinary traffic was recorded from scripts that use real, freshly installed applications like a browser does, with search phrases and texts that were picked to be difficult. Real visitors are easier, other plugins (WooCommerce, Elementor) may not be.
- The Core Rule Set ran in its Docker image at paranoia level 1 without the exclusion plugins for WordPress, Drupal and phpMyAdmin. With them it blocks less of this traffic.
- mgm is mostly path traversal and XSS lists, so it says little about other attacks.
