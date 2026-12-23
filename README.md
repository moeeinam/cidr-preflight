# CIDR Preflight

**Catch overlapping address plans before you join networks.** A small, offline,
dependency-free IPv4/IPv6 reviewer for network and platform engineers.

A branch may use `10.40.8.0/24` while a data centre already owns
`10.40.0.0/16`. Both designs can be valid in isolation, but a proposed link
now needs a deliberate addressing, NAT or routing decision. This tool reports
the intersection before a change window. It does not configure the network.

## Quick start

Python 3.12 recommended. No third-party dependencies, administrator permissions
or network access required. Run from the repository directory.

**Ubuntu/Linux**

```bash
python3 cidr_preflight.py example.json
python3 cidr_preflight.py example.json --json
echo "$?"
python3 -m unittest -v
```

**Windows PowerShell**

```powershell
py -3.12 .\cidr_preflight.py .\example.json
py -3.12 .\cidr_preflight.py .\example.json --json
$LASTEXITCODE
py -3.12 -m unittest -v
```

An example overlap intentionally returns exit code 1.

```text
OVERLAP branch <-> datacentre
  IPv4 10.40.8.0/24 <> 10.40.0.0/16 | right_contains | common 10.40.8.0/24 (256 addresses)
  IPv6 2001:db8:40:8::/64 <> 2001:db8:40::/48 | right_contains | common 2001:db8:40:8::/64 (18446744073709551616 addresses)
CLEAR   branch <-> lab
Collisions: 2
```

## Input contract

Supply a local UTF-8 JSON file (UTF-8 BOM accepted):

```json
{
  "sites": {
    "branch": ["10.40.8.0/24", "2001:db8:40:8::/64"],
    "datacentre": ["10.40.0.0/16", "2001:db8:40::/48"],
    "lab": ["10.50.0.0/16"]
  },
  "links": [["branch", "datacentre"], ["branch", "lab"]]
}
```

- Sites represent distinct address domains. Define the **specific pairs** to
  review. The utility does not assume transitive connectivity.
- Use canonical networks with numeric prefix lengths; host bits in a prefix
  are rejected instead of silently corrected. Duplicate prefixes, names,
  links (including reversals) and malformed JSON fail validation.
- Maximum 256 prefixes across 128 sites and 1 MB of input; no individual
  addresses are enumerated.
- Equal and nested prefixes are reported separately. Adjacent ranges and
  different address families do not overlap. The intersection for two
  overlapping CIDRs is the more specific prefix.
- Results are sorted deterministically by link and network; left and right
  refer to the displayed site order. Counts are address counts, **not** usable
  host counts. JSON numeric address counts are strings to retain IPv6 precision.
- A prefix of `0.0.0.0/0` or `::/0` overlaps every network in its family. Use
  owned/planned allocations rather than default routes unless this is intended.

## Automation

Exit code | Meaning
--- | ---
0 | No overlaps among declared links
1 | One or more overlapping prefix pairs
2 | Invalid input, unusable file or invalid arguments

`--json` emits schema version 1 for CI and integration. Each link contains
an array of overlaps with family, left and right CIDRs, relation, exact common
CIDR and decimal-string address count. Invalid plans are reported to stderr.

## Why this matters

The AWS VPC peering documentation explicitly treats overlapping address blocks
as a connectivity constraint. The same planning question is useful for VPN,
VLAN and routed-domain integration, but different platforms have different
rules. IPv6 and IPv4 are reviewed independently.

- [AWS VPC peering limitations](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html)
- [Python ipaddress documentation](https://docs.python.org/3/library/ipaddress.html)

## Limits and test evidence

This is a mathematical preflight, not a simulator or an IPAM. It does not
inspect live routes, NAT, VRFs, firewall rules, interface metrics, subnet
availability, provider-specific peering rules or indirect links. A collision is
a review signal, not proof of an outage; clear means no overlap for the
declared pairs, not proof that traffic will pass. Overlaps within one site are
not evaluated. Never upload real internal plans or secrets to a public repo.

17 deterministic tests and the example command passed on Debian 13,
Python 3.12.16 on 23 December 2026. A CI workflow targets Ubuntu 24.04 and
Windows Server 2022; see the Actions tab for actual hosted results.
No production traffic or changes were performed.

MIT licensed.
