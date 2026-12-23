"""Offline overlap review for explicitly planned network links."""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

MAX_BYTES = 1_000_000
MAX_PREFIXES = 256
MAX_SITES = 128
SITE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def parse_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {"sites", "links"}:
        raise ValueError("expected an object containing only sites and links")
    sites = plan["sites"]
    if not isinstance(sites, dict) or not 1 <= len(sites) <= MAX_SITES:
        raise ValueError(f"sites must contain 1 to {MAX_SITES} named sites")
    networks = {}
    total = 0
    for name, prefixes in sites.items():
        if not isinstance(name, str) or not SITE_NAME.fullmatch(name):
            raise ValueError("invalid site name (use 1–64 ASCII name characters)")
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError(f"{name}: expected a non-empty prefix list")
        total += len(prefixes)
        if total > MAX_PREFIXES:
            raise ValueError(f"maximum {MAX_PREFIXES} prefixes per plan")
        parsed = set()
        for prefix in prefixes:
            if (
                not isinstance(prefix, str)
                or "/" not in prefix
                or "%" in prefix
                or not prefix.rsplit("/", 1)[1].isascii()
                or not prefix.rsplit("/", 1)[1].isdigit()
            ):
                raise ValueError(f"{name}: expected a CIDR with numeric prefix length")
            try:
                network = ipaddress.ip_network(prefix, strict=True)
            except ValueError as exc:
                raise ValueError(f"{name}: invalid CIDR {prefix!r}") from exc
            if network in parsed:
                raise ValueError(f"{name}: duplicate prefix {network}")
            parsed.add(network)
        networks[name] = sorted(
            parsed, key=lambda n: (n.version, int(n.network_address), n.prefixlen)
        )

    links = plan["links"]
    if not isinstance(links, list) or not links:
        raise ValueError("links must be a non-empty list of site pairs")
    pairs = set()
    for link in links:
        if (
            not isinstance(link, list)
            or len(link) != 2
            or not all(isinstance(name, str) and name in sites for name in link)
            or link[0] == link[1]
        ):
            raise ValueError("each link must join two different, declared sites")
        pair = tuple(sorted(link))
        if pair in pairs:
            raise ValueError(f"duplicate link {pair[0]} <-> {pair[1]}")
        pairs.add(pair)
    return networks, sorted(pairs)


def audit(plan):
    networks, links = parse_plan(plan)
    report = []
    for left, right in links:
        collisions = []
        for a in networks[left]:
            for b in networks[right]:
                if a.version != b.version or not a.overlaps(b):
                    continue
                relation = (
                    "equal" if a == b
                    else "left_contains" if b.subnet_of(a)
                    else "right_contains"
                )
                common = a if a.prefixlen >= b.prefixlen else b
                collisions.append(
                    {
                        "family": f"IPv{a.version}",
                        "left_cidr": str(a),
                        "right_cidr": str(b),
                        "relation": relation,
                        "overlap": str(common),
                        "overlap_addresses": str(common.num_addresses),
                    }
                )
        report.append(
            {"left": left, "right": right, "overlaps": collisions}
        )
    return {
        "schema_version": 1,
        "links": report,
        "collision_count": sum(len(link["overlaps"]) for link in report),
    }


def read_plan(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError(f"input exceeds {MAX_BYTES} bytes")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)


def render(report):
    lines = []
    for link in report["links"]:
        label = f"{link['left']} <-> {link['right']}"
        if not link["overlaps"]:
            lines.append(f"CLEAR   {label}")
            continue
        lines.append(f"OVERLAP {label}")
        for item in link["overlaps"]:
            lines.append(
                f"  {item['family']} {item['left_cidr']} <> {item['right_cidr']}"
                f" | {item['relation']} | common {item['overlap']}"
                f" ({item['overlap_addresses']} addresses)"
            )
    lines.append(f"Collisions: {report['collision_count']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, help="local UTF-8 plan JSON")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    try:
        report = audit(read_plan(args.plan))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Invalid plan: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 1 if report["collision_count"] else 0


if __name__ == "__main__":
    sys.exit(main())
