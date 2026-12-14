"""Reproduce the M08 maintenance comparison using previously acquired source bytes."""

import argparse
import json
from hashlib import sha256
from importlib.metadata import distribution
from ipaddress import ip_network
from pathlib import Path
from xml.etree import ElementTree

import idna

from website_modernization.network.policy import address_disposition
from website_modernization.tools._offline_psl import PSL_COMMIT, PSL_SHA256

UPSTREAM_COMMIT = "52389f110536e0a394bb64e93ed532183506f2da"
HASHES = {
    "packaged_psl": PSL_SHA256,
    "distributed_psl": "be3c5efd9195a1085de3e1520363d0bce8908752a69790d561fd90a7833f78c6",
    "immutable_psl": "29b7fe2c9816743363a3661a60cac7a656cb545b5a658d95075738e5f69eb45b",
    "ipv4": "0f89fc12d6993f0ceb55565add3674fa4b2b45d36a1fb541afc132469b3f0c3c",
    "ipv6": "660acf0201b462b8d820605ba1cb20c4ed216acd883ee4a55a17453d73d4c3aa",
}
HOSTS = (
    "tenant.org.bd",
    "tenant.com.kh",
    "tenant.bank.in",
    "tenant.unknown.bd",
    "tenant.unknown.kh",
    "żółć.pl",
    "tenant.foo.ck",
    "tenant.www.ck",
    "tenant.blogspot.com",
)


def icann(data: bytes) -> set[str]:
    start = "// ===BEGIN ICANN DOMAINS==="
    stop = "// ===END ICANN DOMAINS==="
    block = data.decode("utf-8").split(start, 1)[1].split(stop, 1)[0]
    return {line for line in block.splitlines() if line and not line.startswith("//")}


def registrable(host: str, rules: set[str]) -> str | None:
    labels = idna.decode(idna.encode(host)).split(".")
    for offset in range(len(labels)):
        suffix = ".".join(labels[offset:])
        if "!" + suffix in rules:
            return idna.encode(suffix).decode()
        if suffix in rules or "*." + ".".join(labels[offset + 1 :]) in rules:
            return idna.encode(".".join(labels[offset - 1 :])).decode() if offset else None
    return None


def registry(data: bytes) -> dict[str, object]:
    xml = ElementTree.fromstring(data)
    rows = []
    for record in xml.findall(".//{*}record"):
        for prefix in record.findtext("{*}address", "").split(","):
            network = ip_network(prefix.strip())
            rows.append(
                {
                    "prefix": str(network),
                    "globally_reachable": record.findtext("{*}global", "").strip() or None,
                    "first": address_disposition(str(network.network_address)),
                    "last": address_disposition(str(network.broadcast_address)),
                }
            )
    return {"updated": xml.findtext("{*}updated"), "prefixes": rows}


def compare(
    packaged: bytes, distributed: bytes, immutable: bytes, ipv4: bytes, ipv6: bytes
) -> dict[str, object]:
    sources = dict(zip(HASHES, (packaged, distributed, immutable, ipv4, ipv6), strict=True))
    for name, raw in sources.items():
        if sha256(raw).hexdigest() != HASHES[name]:
            raise ValueError(f"{name} does not match the recorded maintenance source.")
    old = icann(packaged)
    new = icann(distributed)
    if new != icann(immutable):
        raise ValueError("Upstream ICANN rules do not match the immutable source.")
    return {
        "hashes": HASHES,
        "packaged_commit": PSL_COMMIT,
        "upstream_commit": UPSTREAM_COMMIT,
        "packaged_count": len(old),
        "upstream_count": len(new),
        "additions": sorted(new - old),
        "removals": sorted(old - new),
        "domains": [
            {
                "hostname": host,
                "packaged": registrable(host, old),
                "upstream": registrable(host, new),
            }
            for host in HOSTS
        ],
        "iana": {"ipv4": registry(ipv4), "ipv6": registry(ipv6)},
    }


def read(path: Path) -> bytes:
    with path.open("rb") as stream:
        return stream.read(1024 * 1024 + 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("distributed", "immutable", "ipv4", "ipv6"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    packaged = read(Path(distribution("tldextract").locate_file("tldextract/.tld_set_snapshot")))
    report = compare(
        packaged, read(args.distributed), read(args.immutable), read(args.ipv4), read(args.ipv6)
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
