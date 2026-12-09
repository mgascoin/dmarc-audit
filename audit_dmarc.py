#!/usr/bin/env python3
"""
audit_dmarc.py — DMARC audit of a list of domains.

Usage:
    python3 audit_dmarc.py domains.txt

domains.txt: one domain per line (empty lines and lines starting
with # are ignored). http(s):// and www. prefixes are stripped
automatically.

Output:
    - a summary in the terminal (no DMARC / p=none / quarantine / reject)
    - a dmarc_results.csv file with per-domain details

Dependency: dnspython  (pip install dnspython)
"""

import csv
import sys
from collections import Counter
from typing import List, Optional, Tuple
import dns.resolver

OUTPUT_FILE = "dmarc_results.csv"

CATEGORIES = [
    "no DMARC",
    "p=none",
    "p=quarantine",
    "p=reject",
    "invalid",
    "DNS error",
]

class SPFPermError(Exception):
    """An SPF record that receivers cannot evaluate (RFC 7208 "permerror")."""

def normalize_domain(line: str) -> str:
    d = line.strip().lower()
    for prefix in ("https://", "http://"):
        if d.startswith(prefix):
            d = d[len(prefix):]
    d = d.split("/")[0]
    if d.startswith("www."):
        d = d[4:]
    return d

def parse_tags(record: str) -> dict:
    tags = {}
    for chunk in record.split(";"):
        if "=" in chunk:
            key, value = chunk.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags

def rua_problem(rua: str) -> str:
    """Return what is wrong with the rua tag of a DMARC record, or "".

    rua is where receivers send their daily aggregate reports.
    RFC 7489 section 6.3: it is a comma-separated list of URIs, so each
    address needs the "mailto:" prefix. Without it, most receivers
    ignore the tag and send no reports at all.
    """
    if not rua:
        return "no rua, nobody receives the aggregate reports"
    for uri in rua.split(","):
        uri = uri.strip()
        if not uri.lower().startswith("mailto:"):
            return f"rua '{uri}' lacks the mailto: prefix"
    return ""

def audit_domain(domain: str, resolver: dns.resolver.Resolver) -> dict:
    result = {
        "domain": domain,
        "category": "",
        "p": "",
        "sp": "",
        "pct": "",
        "rua": "",
        "record": ""
    }
    try:
        answer = resolver.resolve(f"_dmarc.{domain}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        result["category"] = "no DMARC"
        return result
    except Exception as e:  # timeout, SERVFAIL, etc.
        result["category"] = "DNS error"
        result["record"] = type(e).__name__
        return result

    # A TXT record can be split into several strings: join them back together.
    texts = [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    dmarc = [t for t in texts if t.strip().lower().startswith("v=dmarc1")]

    if not dmarc:
        result["category"] = "no DMARC"
        return result
    if len(dmarc) > 1:
        # The RFC requires a single record: several records = DMARC is ignored.
        result["category"] = "invalid"
        result["record"] = " | ".join(dmarc)
        return result

    record = dmarc[0]
    tags = parse_tags(record)
    p = tags.get("p", "").lower()
    result.update(
        record=record,
        p=p,
        sp=tags.get("sp", ""),
        pct=tags.get("pct", ""),
        rua=tags.get("rua", ""),
    )
    result["category"] = f"p={p}" if p in ("none", "quarantine", "reject") else "invalid"
    return result

def get_spf_record(domain: str, resolver: dns.resolver.Resolver) -> Optional[str]:
    """Return a domain's SPF record, or None if it has none."""
    try:
        answer = resolver.resolve(domain, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    texts = [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
    spf = [t for t in texts if t.strip().lower().startswith("v=spf1")]
    if len(spf) > 1:
        # RFC 7208 section 4.5: several SPF records on one name = permerror.
        raise SPFPermError(f"multiple SPF records at {domain}")
    return spf[0] if spf else None

def dns_lookup_terms(spf: str) -> List[str]:
    """Return the terms of an SPF record that trigger a DNS lookup.

    RFC 7208 section 5.1: terms after "all" are never evaluated, and
    "redirect" is ignored whenever the record contains "all".
    """
    terms = spf.split()[1:]  # skip "v=spf1"
    # Must be known before the loop: "redirect" may come before "all".
    has_all = any(t.lstrip("+-~?").lower() == "all" for t in terms)
    lookup_terms = []
    for term in terms:
        name = term.lstrip("+-~?").lower()
        if name == "all":
            break  # evaluation always stops here: later terms never run
        mechanism = name.split(":")[0].split("/")[0].split("=")[0]
        if mechanism == "redirect" and has_all:
            continue  # ignored because the record contains "all"
        if mechanism in ("include", "a", "mx", "ptr", "exists", "redirect"):
            lookup_terms.append(term)
    return lookup_terms

def count_spf_lookups(domain: str, resolver: dns.resolver.Resolver, chain: Tuple[str, ...] = ()) -> int:
    """Count the DNS lookups triggered by evaluating a domain's SPF,
    following include and redirect recursively."""
    if domain in chain:  # loop guard: a.com -> b.com -> a.com
        return 0
    spf = get_spf_record(domain, resolver)
    if spf is None:
        return 0

    count = 0
    for term in dns_lookup_terms(spf):
        count += 1  # the term itself costs one lookup
        name = term.lstrip("+-~?").lower()
        if name.startswith("include:"):
            target = name.split(":", 1)[1]
            count += count_spf_lookups(target, resolver, chain + (domain,))
        elif name.startswith("redirect="):
            target = name.split("=", 1)[1]
            count += count_spf_lookups(target, resolver, chain + (domain,))
    return count

def spf_summary(domain: str, resolver: dns.resolver.Resolver) -> dict:
    """Return the SPF lookup count and status for a domain."""
    for attempt in range(2):  # one retry on timeout
        try:
            if get_spf_record(domain, resolver) is None:
                return {"spf_lookups": "", "spf_status": "no SPF"}
            lookups = count_spf_lookups(domain, resolver)
            status = "permerror (>10)" if lookups > 10 else "ok"
            return {"spf_lookups": lookups, "spf_status": status}
        except SPFPermError as e:
            return {"spf_lookups": "", "spf_status": f"permerror ({e})"}
        except dns.resolver.LifetimeTimeout as e:
            if attempt == 1:  # second timeout in a row: give up
                return {"spf_lookups": "", "spf_status": f"DNS error ({type(e).__name__})"}
        except Exception as e:  # SERVFAIL, NoNameservers, etc.: no point retrying
            return {"spf_lookups": "", "spf_status": f"DNS error ({type(e).__name__})"}
        
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 audit_dmarc.py domains.txt")
        sys.exit(1)

    with open(sys.argv[1], encoding="utf-8") as f:
        domains = [
            normalize_domain(line) for line in f
            if line.strip() and not line.strip().startswith("#")
        ]
    domains = list(dict.fromkeys(domains))  # remove duplicates, keep order

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 6  

    results = []
    for i, d in enumerate(domains, 1):
        r = audit_domain(d, resolver)
        r.update(spf_summary(d, resolver))  # add spf_lookups and spf_status
        results.append(r)
        spf_info = r["spf_status"] if r["spf_lookups"] == "" else f"{r['spf_lookups']}/10 {r['spf_status']}"
        print(f"[{i:>3}/{len(domains)}] {d:<35} {r['category']:<14} SPF: {spf_info}")

    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()) if results else ["domain"])
        w.writeheader()
        w.writerows(results)

    total = len(results)
    counts = Counter(r["category"] for r in results)
    print("\n===== Summary =====")
    for c in CATEGORIES:
        n = counts.get(c, 0)
        if n or c in ("no DMARC", "p=none", "p=quarantine", "p=reject"):
            percent = (100 * n / total) if total else 0
            print(f"{c:<14} {n:>4}  ({percent:.0f} %)")
    no_rua = sum(1 for r in results if r["p"] and not r["rua"])
    partial_pct = sum(1 for r in results if r["pct"] and r["pct"] != "100")
    print(f"\nDMARC without reports (no rua): {no_rua}")
    # A rua without "mailto:" is ignored by most receivers: no reports either.
    bad_rua = sum(1 for r in results if r["rua"] and rua_problem(r["rua"]))
    print(f"DMARC rua without mailto (ignored): {bad_rua}")    
    print(f"DMARC partially enforced (pct < 100): {partial_pct}")
    spf_ok = sum(1 for r in results if r["spf_status"] == "ok")
    # Still valid, but one new include away from the limit of 10.
    spf_near_limit = sum(1 for r in results if r["spf_status"] == "ok" and r["spf_lookups"] >= 8)
    spf_permerror = sum(1 for r in results if r["spf_status"] == "permerror (>10)")
    spf_multiple = sum(1 for r in results if r["spf_status"].startswith("permerror (multiple"))
    no_spf = sum(1 for r in results if r["spf_status"] == "no SPF")
    spf_errors = sum(1 for r in results if r["spf_status"].startswith("DNS error"))
    print("\n===== SPF =====")
    print(f"ok (<= 10 lookups)     {spf_ok:>4}")
    print(f"  near limit (8-10)    {spf_near_limit:>4}")
    print(f"permerror (> 10)       {spf_permerror:>4}")
    print(f"permerror (multiple)   {spf_multiple:>4}")
    print(f"no SPF                 {no_spf:>4}")
    print(f"DNS error              {spf_errors:>4}")
    print(f"\nDetails: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
