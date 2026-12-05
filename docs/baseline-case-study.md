# SiteSentry in CI · hardening a web response

**Question.** Can a grade-based gate tell whether a deployment improved its headers and catch a new issue when the grade stays the same?

[Open the interactive before-and-after report](https://vicuvi1.github.io/SiteSentry/baseline-review.html)

## Two-minute walkthrough

1. **Scan the starting response.** The loopback fixture lacks an enforcing Content Security Policy, clickjacking protection, `X-Content-Type-Options`, and `Referrer-Policy`.
2. **Apply the header changes and rescan.** The fixture adds a CSP with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: strict-origin-when-cross-origin`. Four checks move from FAIL to PASS. The score rises from **37 to 59** and the regression gate exits **0**.
3. **Introduce a new issue.** A later response sets a demo cookie without the `Secure` attribute. The score drops to **51**, but the letter grade stays at **F**. The baseline gate catches the new cookie finding and exits **1**.
4. **Check coverage.** When the cookie is removed, its three assessed checks disappear. With `--require-baseline-coverage`, the comparison exits **2** and names the unavailable checks. Review whether the application change was expected before updating the baseline.

![SiteSentry compares the before and after responses and highlights four check improvements](img/baseline-review.png)

![Expanded SiteSentry evidence shows the enforced Content Security Policy captured after hardening](img/baseline-header-evidence.png)

## Reproduce it

From the repository root, run:

```text
python -m tools.review_baseline --html baseline-review.html
```

Open `baseline-review.html` and use **Differences** to inspect the changed checks. Expand **Observed evidence** on a changed check to see the header value captured from the corrected response. The replay starts a short-lived local HTTP fixture, runs SiteSentry's regular scanner and CLI gate, and asserts the expected exit codes. DNS and service-port probes are off. The fixture deliberately remains HTTP-only, which explains the F grade throughout this lab.

| Replay stage | Score | Gate exit |
| --- | --- | --- |
| Before to after header hardening | 37 → 59 | 0 |
| Hardened baseline to response with insecure cookie flag | 59 → 51 | 1 |
| Cookie checks disappear with strict coverage enabled | 51 → 59 | 2 |

## Use it in a deployment gate

Retain a JSON report from the approved deployment. Compare the next deployment using the same URL scope and scan options:

```bash
sitesentry https://app.example.com --json current.json --baseline approved.json \
  --fail-on-regression --require-baseline-coverage
```

Exit **1** means there are new findings or existing findings moved to a worse status. Exit **2** means the scan or baseline could not support the requested comparison. Use the coverage flag when stable check coverage matters. An intentional change, such as cookie removal, can require reviewing and refreshing the baseline. Attach the JSON report to the CI run so reviewers can see the check IDs and evidence.
