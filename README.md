# mC0de Redirect Trace 1.0.0

Follow one public URL and inspect each HTTP response without exposing the URL in the report. Requires Node.js 18 or later. Uses only Node built-ins.

## Usage

From the extracted directory run:

    node mc0de-redirect-trace.cjs https://example.com/
    node mc0de-redirect-trace.cjs https://example.com/ --max-hops 3 --quiet
    node mc0de-redirect-trace.cjs https://example.com/ --json --output trace.json

Installed command:

    mc0de-redirect-trace <http(s)://URL> [--max-hops N] [--json] [--quiet] [--output PATH]
    mc0de-redirect-trace --help
    mc0de-redirect-trace --version

The redirect limit is 0–20, default 10. Zero still fetches the first permitted page. Only 301, 302, 303, 307 and 308 can be followed. Relative destinations resolve against the current URL. Each request uses GET.

--json prints a single JSON object for a completed or incomplete trace. --quiet keeps the final result. There are no progress messages. Diagnostics go to stderr. --output exclusively creates a JSON file in an existing directory, independent of stdout format. Pick a fresh name. The CLI never overwrites or removes files. An interrupted write can leave a partial new file.

## Reading the result

Hops count observed page responses starting at 1. Requests include robots requests and redirects, even when a request fails after it starts. A skipped or failed page with no processed response has no result row. The originChange and downgrade fields describe the outgoing redirect on that row. Findings use the hop number as their location.

| Rule | Meaning |
| --- | --- |
| RT-001 | HTTPS would change to HTTP. The destination was not requested. |
| RT-002 | Missing or malformed redirect Location. |
| RT-003 | The redirect returns to a visited URL. |
| RT-004 | Following this response would exceed the redirect cap. |
| RT-005 | Terminal HTTP 4xx or 5xx, except a 403 with cf-ray. |

Exit 0 means a clean 2xx terminal response. Exit 1 means invalid arguments, an unsafe initial target, fatal error or export failure. Exit 2 means a finding or incomplete trace. A final 404 is a complete trace with a finding. Other 3xx responses, 403 with cf-ray, unsafe redirects, robots restrictions, network errors and exhausted budgets are incomplete. Check the reason code before relying on a partial trace.

## Limits and privacy

- User agent mC0de/mc0de-redirect-trace. Sequential requests with at least 250 ms between starts on the same origin. No retries. The 100-request budget includes robots. Each request has 10 seconds including DNS. The run has 60 seconds overall.
- Decoded limits are 2 MiB for each page response and 512 KiB for each robots response. Identity, gzip, deflate and Brotli are supported. Page data is streamed and discarded. Robots text is used in memory for the run only.
- The marked net-safety v1.0.1 code comes from X-Ray v1.2.6. All DNS answers must be public. The connection uses the validated address with the original host for TLS. No cookies or authentication. Only HTTP and HTTPS.
- Each origin gets a robots check before page access. Up to five robots redirects are followed without recursive checks. Rules apply to the original origin. Specific groups are merged, the longest match wins and Allow wins ties. A 4xx other than 429 permits crawling. Other failures stop the trace.
- Numeric origin and path identifiers are local to one run. Path IDs exclude query and fragment, so query variants may share an ID. Identifiers let you see repeats but cannot recover a URL. Reports contain no raw URL, server-supplied text, file path or body.
- Do not supply secrets. Credential and query screening is heuristic. The shell may retain arguments. Permitted URLs including ordinary queries are sent to the destination server. DNS lookups can disclose hostnames.

## Scope and tests

Link Patrol handles bulk link crawling, X-Ray handles header grading, and Site Map handles sitemap generation. Batch URLs and timing comparisons are deferred. No browser or JavaScript rendering. Run npm test for offline fixtures, including the npm dry-run file list.

MIT. See LICENSE.txt.

## Links

- Website: [mc0de.com](https://mc0de.com/)
- Source code: [github.com/ximoex/mc0de-redirect-trace](https://github.com/ximoex/mc0de-redirect-trace)
- npm: [npmjs.com/package/mc0de-redirect-trace](https://www.npmjs.com/package/mc0de-redirect-trace)

© 2026 mC0de. Released under the MIT License.
