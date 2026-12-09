# dmarc-audit

A small Python tool to check the **DMARC** configuration of a list of domains in bulk.

It sorts each domain into one of these categories:

| Category | Meaning |
|---|---|
| `no DMARC` | No record published: the domain can be spoofed, and its emails may be rejected by some mail providers |
| `p=none` | DMARC in monitoring mode: emails get through, but nothing prevents the domain from being spoofed |
| `p=quarantine` | Unauthenticated emails are sent to spam |
| `p=reject` | Unauthenticated emails are refused: this is the strongest protection |
| `invalid` | Malformed record, or several records published (DMARC is then ignored) |
| `DNS error` | Timeout or DNS server error |

It also flags three common weak spots:
- a DMARC record **without a reporting address** (no `rua`): the owner cannot see who is sending emails on their behalf;
- a reporting address **without the `mailto:` prefix** (`rua=dmarc@example.com` instead of `rua=mailto:dmarc@example.com`): most receivers ignore it, so no reports either;
- a DMARC policy **only partially enforced** (`pct` < 100).

## Why it matters

Since 2024, Gmail and Yahoo require SPF, DKIM and DMARC from bulk senders. Microsoft followed in May 2025 for Outlook.com. Since November 5, 2026, rejections have been reported on Outlook.com, Hotmail, Live and MSN for domains **without a DMARC record**, whatever their sending volume:

```
550 5.7.1 Message rejected: Message lacks SPF/DKIM/DMARC Auth Records
```

For an e-commerce site, this can mean order confirmations or password reset emails that never arrive.

## SPF DNS lookup count

For each domain, the tool also reads the SPF record and counts the DNS lookups it triggers, following `include` and `redirect` recursively. Beyond 10 lookups, the standard (RFC 7208) requires a `permerror` result: SPF fails, even for legitimate emails.

| Status | Meaning |
|---|---|
| `ok` | 10 lookups or fewer |
| `permerror (>10)` | Limit exceeded: the SPF record is broken |
| `permerror (multiple …)` | Several SPF records on the same domain: receivers cannot pick one, so SPF fails (RFC 7208 §4.5) |
| `no SPF` | No SPF record |
| `DNS error (…)` | DNS error, with its type (on a timeout, the tool retries once) |

The summary also shows how many domains are at 8 to 10 lookups: still valid, but one new tool away from the limit.

## A non-intrusive check

A DMARC record is a **public** DNS TXT record, published at `_dmarc.<domain>`. Every mail server reads it to decide what to do with the emails it receives.

The tool only **reads this public record**, just like any mail server would. It sends no email, tests no vulnerability and does not contact the audited domains' servers.

## Installation

Python 3.8 or later.

```bash
git clone https://github.com/mgascoin/dmarc-audit.git
cd dmarc-audit
pip install -r requirements.txt
```

## Usage

1. Create a `domains.txt` file with one domain per line:

```
# Lines starting with # are ignored
example.com
https://www.example.org/
example.net
```

`http(s)://` prefixes, `www.` and URL paths are stripped automatically, and duplicates are removed.

2. Run the audit:

```bash
python3 audit_dmarc.py domains.txt
```

3. Sample output (example domains, made-up results):

```
[  1/3] example.com                         p=none         SPF: 9/10 ok
[  2/3] example.org                         no DMARC       SPF: 12/10 permerror (>10)
[  3/3] example.net                         p=reject       SPF: 3/10 ok

===== Summary =====
no DMARC          1  (33 %)
p=none            1  (33 %)
p=quarantine      0  (0 %)
p=reject          1  (33 %)

DMARC without reports (no rua): 0
DMARC rua without mailto (ignored): 0
DMARC partially enforced (pct < 100): 0

===== SPF =====
ok (<= 10 lookups)        2
  near limit (8-10)       1
permerror (> 10)          1
permerror (multiple)      0
no SPF                    0
DNS error                 0

Details: dmarc_results.csv
```

The `dmarc_results.csv` file contains the details for each domain: DMARC category, values of `p`, `sp`, `pct` and `rua`, the full DMARC record, and the SPF lookup count and status (`spf_lookups`, `spf_status`).

## Your domain has no DMARC record?

Start in monitoring mode to receive reports without blocking anything:

```
_dmarc.yourdomain.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.com"
```

Then analyze the reports to identify all your legitimate sending services (ESP, CRM, invoicing tool…). Once they all pass SPF or DKIM with an aligned domain, move gradually to `p=quarantine`, then `p=reject`.

## Limitations

- The tool queries `_dmarc.<domain>` directly and does not fall back to the organizational domain for subdomains. For a subdomain without its own record, the parent domain's policy (via `sp=` or `p=`) may still apply.
- It checks the **presence and policy** of DMARC, not the actual alignment of sent emails. For that, look at DMARC reports or at the `Authentication-Results` headers of a received email.
- The SPF count covers the main domain only. Marketing emails are often sent from a subdomain (`news.brand.com`) or with an ESP's `Return-Path`, which have their own SPF. A main SPF in `permerror` does not necessarily stop newsletters from being delivered.
- SPF macros (`%{i}`, `%{d}`…) are not interpreted.
- If a domain publishes several SPF records (which is already an error), only the first one is analyzed.

## License

[MIT](LICENSE)
