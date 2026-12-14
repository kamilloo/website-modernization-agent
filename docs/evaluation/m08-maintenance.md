# M08 security data maintenance

Review date 2026-12-14. Retrieval was development-only over HTTPS. Accepted runtime T01 and policy behavior were retained. Independent review of the maintenance disposition is pending.

## PSL — CR-M03-006

| Artifact | Revision/date | SHA-256 |
|---|---|---|
| tldextract 5.4.0 packaged `.tld_set_snapshot` | `5fc8d12c1624ddbc56a80e944aca151a8ee466a1`, 2025-04-07 15:51:09 UTC | `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38` |
| Official distributed list | `52389f110536e0a394bb64e93ed532183506f2da`, 2026-12-13 18:26:49 UTC | `be3c5efd9195a1085de3e1520363d0bce8908752a69790d561fd90a7833f78c6` |
| Immutable Git source at the distributed list's revision | Same revision. The distribution adds provenance headers. | `29b7fe2c9816743363a3661a60cac7a656cb545b5a658d95075738e5f69eb45b` |

The exact input sources are the [official distribution](https://publicsuffix.org/list/public_suffix_list.dat), the [immutable source](https://github.com/publicsuffix/list/blob/52389f110536e0a394bb64e93ed532183506f2da/public_suffix_list.dat) and the [pinned engine distribution](https://pypi.org/project/tldextract/5.4.0/). The PSL data terms are MPL-2.0 and the engine is BSD-3-Clause.

The ICANN rule sets contain 6,871 packaged and 6,953 upstream rules, with 108 additions and 26 removals. Poland's ICANN entries are identical. Changes elsewhere include replacement of Bangladesh and Cambodia wildcards with explicit zones, new India and Indonesia rules, and removal of retired suffixes. The exact ICANN diff is below. Private rules stay outside interpretation. Retain the package snapshot to preserve accepted identities in the Poland V0.1 scope and to avoid an unreviewed compatibility change for non-.pl identities. A newer snapshot would change some T01 results. For example, `tenant.bank.in` is normalized to the registrable domain `bank.in` under the retained snapshot. The refreshed list makes `tenant.bank.in` the registrable domain.

Before release and at least quarterly, retrieve and hash the distributed and immutable source, verify the rule sets correspond, compare ICANN additions/removals by market and eligible suffix, and review changed identities and notices. If approved, update the packaged pin and regenerate focused wildcard, exception, IDNA, private exclusion, corrupt resource, subprocess guard and wheel fixtures. Version and replay-gate any changed identity semantics. The worker consumes only the verified packaged bytes and uses disabled network/cache paths.

## IANA special-purpose registries — CR-M04-008

| Official XML | Registry last updated | Retrieved SHA-256 |
|---|---|---|
| [IPv4 XML](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xml) | 2026-12-08 | `0f89fc12d6993f0ceb55565add3674fa4b2b45d36a1fb541afc132469b3f0c3c` |
| [IPv6 XML](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xml) | 2025-10-09 | `660acf0201b462b8d820605ba1cb20c4ed216acd883ee4a55a17453d73d4c3aa` |

The comparison uses IANA address blocks, globally reachable flags and cited RFCs, with both endpoints of each prefix evaluated under CPython 3.12.16 and policy 1.0. Registry data terms are documented by IANA. The project keeps the registries outside the packaged runtime. [IANA licensing terms](https://www.iana.org/help/licensing-terms)

All false, empty and N/A registry entries were prohibited at both boundaries. The three IPv4 blocks and one IPv6 block with permitted boundaries were already permitted and marked globally reachable. Stricter exclusions remain for IPv4 PCP/TURN anycast, IPv6 translation and entries inside the 2001::/23 guard including the globally reachable anycasts and Drone Remote ID block. IPv6 Dummy and SRv6 SIDs are outside 2000::/3. The Azure platform IP remains explicitly blocked. Validate actual numeric peer, fresh proofs, mixed-family behavior and redirect reauthorization through the accepted integration fixtures. Preserve policy/config 1.0 because the comparison found no missing conservative exclusion among reviewed prefixes. Repeat the source-backed review before release and quarterly or after registry/toolchain changes.

## Extracted registry comparison

| Prefix | IANA globally reachable | First / last boundary |
|---|---|---|
| `0.0.0.0/8` | False | prohibited / prohibited |
| `0.0.0.0/32` | False | prohibited / prohibited |
| `10.0.0.0/8` | False | prohibited / prohibited |
| `100.64.0.0/10` | False | prohibited / prohibited |
| `127.0.0.0/8` | False | prohibited / prohibited |
| `169.254.0.0/16` | False | prohibited / prohibited |
| `172.16.0.0/12` | False | prohibited / prohibited |
| `192.0.0.0/24` | False | prohibited / prohibited |
| `192.0.0.0/29` | False | prohibited / prohibited |
| `192.0.0.8/32` | False | prohibited / prohibited |
| `192.0.0.9/32` | True | prohibited / prohibited |
| `192.0.0.10/32` | True | prohibited / prohibited |
| `192.0.0.170/32` | False | prohibited / prohibited |
| `192.0.0.171/32` | False | prohibited / prohibited |
| `192.0.2.0/24` | False | prohibited / prohibited |
| `192.31.196.0/24` | True | permitted / permitted |
| `192.52.193.0/24` | True | permitted / permitted |
| `192.88.99.0/24` | blank | prohibited / prohibited |
| `192.88.99.2/32` | False | prohibited / prohibited |
| `192.168.0.0/16` | False | prohibited / prohibited |
| `192.175.48.0/24` | True | permitted / permitted |
| `198.18.0.0/15` | False | prohibited / prohibited |
| `198.51.100.0/24` | False | prohibited / prohibited |
| `203.0.113.0/24` | False | prohibited / prohibited |
| `240.0.0.0/4` | False | prohibited / prohibited |
| `255.255.255.255/32` | False | prohibited / prohibited |
| `::1/128` | False | prohibited / prohibited |
| `::/128` | False | prohibited / prohibited |
| `::ffff:0.0.0.0/96` | False | prohibited / prohibited |
| `64:ff9b::/96` | True | prohibited / prohibited |
| `64:ff9b:1::/48` | False | prohibited / prohibited |
| `100::/64` | False | prohibited / prohibited |
| `100:0:0:1::/64` | False | prohibited / prohibited |
| `2001::/23` | False | prohibited / prohibited |
| `2001::/32` | N/A | prohibited / prohibited |
| `2001:1::1/128` | True | prohibited / prohibited |
| `2001:1::2/128` | True | prohibited / prohibited |
| `2001:1::3/128` | True | prohibited / prohibited |
| `2001:2::/48` | False | prohibited / prohibited |
| `2001:3::/32` | True | prohibited / prohibited |
| `2001:4:112::/48` | True | prohibited / prohibited |
| `2001:10::/28` | blank | prohibited / prohibited |
| `2001:20::/28` | True | prohibited / prohibited |
| `2001:30::/28` | True | prohibited / prohibited |
| `2001:db8::/32` | False | prohibited / prohibited |
| `2002::/16` | N/A | prohibited / prohibited |
| `2620:4f:8000::/48` | True | permitted / permitted |
| `3fff::/20` | False | prohibited / prohibited |
| `5f00::/16` | False | prohibited / prohibited |
| `fc00::/7` | False | prohibited / prohibited |
| `fe80::/10` | False | prohibited / prohibited |

## ICANN rule changes

Added

`abg.ec`, `ac.bd`, `ad.vn`, `adm.ec`, `aero.in`, `agric.bw`, `agron.ec`, `ai.bd`, `ai.id`, `alumni.in`, `ap.vn`, `api.br`, `arqt.ec`, `art.ec`, `audnedal.no`, `bank.in`, `bar.ec`, `bd`, `biz.gh`, `chef.ec`, `co.bd`, `com.bd`, `com.kh`, `cont.ec`, `cpa.ec`, `cue.ec`, `cyb.ge`, `dent.ec`, `dgn.ec`, `disco.ec`, `doc.ec`, `edu.bd`, `edu.fj`, `edu.kh`, `eng.ec`, `esm.ec`, `fin.in`, `fot.ec`, `gal.ec`, `gielda.no`, `gov.bd`, `gov.cz`, `gov.kh`, `gye.ec`, `hamarøy.no`, `hotel`, `hue.vn`, `ia.bo`, `ia.br`, `ia.ve`, `ibr.ec`, `id.bd`, `id.fj`, `info.bd`, `it.bd`, `karlsøy.no`, `kh`, `kop.id`, `lat.ec`, `llc.ge`, `loj.ec`, `me.bw`, `mil.bd`, `mktg.ec`, `mon.ec`, `net.bd`, `net.gh`, `net.kh`, `ntr.ec`, `odont.ec`, `on.vn`, `online.ge`, `org.bd`, `org.kh`, `org.sk`, `prof.ec`, `psic.ec`, `psiq.ec`, `pub.ec`, `re.no`, `rio.ec`, `rrpp.ec`, `sal.ec`, `sch.bd`, `school.in`, `seg.ar`, `shop.bw`, `social.br`, `su.it`, `sud-sardegna.it`, `sudsardegna.it`, `suohkan.no`, `tech.ec`, `tjielte.no`, `tnx.ge`, `tul.ec`, `tur.ec`, `tv.bd`, `ub.in`, `uenorge.no`, `uio.ec`, `ulstein.no`, `verbano-cusio-ossola.it`, `vet.ec`, `web`, `xxx.ec`, `xyz.br`, `ᬩᬮᬶ.id`

Removed

`*.bd`, `*.kh`, `ac.tj`, `aquila.it`, `audnedaln.no`, `bentley`, `bjarkoy.no`, `bjarkøy.no`, `cc.nd.us`, `dunlop`, `frei.no`, `goo`, `helsinki`, `juniper`, `lancaster`, `lib.ms.us`, `lib.nd.us`, `mosvik.no`, `perso.sn`, `pramerica`, `redstone`, `schools.nsw.edu.au`, `trentinosudtirol.it`, `valdaosta.it`, `wolterskluwer`, `xihuan`

## Reproduce the comparison offline

Run the following against the four previously acquired authoritative files. The utility locates the packaged snapshot as data through the installed distribution metadata and verifies all five recorded SHA-256 values before parsing. It emits sorted rule changes, concrete identity comparisons, registry dates and both endpoint classifications for every prefix. It makes no requests and never writes a replacement snapshot or changes the address policy.

```sh
PYTHONPATH="$PWD/tests/offline" uv run --locked python evaluations/compare_m08_sources.py \
  --distributed /review/psl-distributed.dat --immutable /review/psl-immutable.dat \
  --ipv4 /review/iana-ipv4.xml --ipv6 /review/iana-ipv6.xml > maintenance-comparison.json
```

The corrected review rerun on Linux CPython 3.12.16 reproduced 108 additions, 26 removals and the recorded registry rows. Its JSON SHA-256 was `d64e05e5b5da6f50df3054d9f7ce8ba329211b9afa19bf7316e0efa9c2b9f5a0`. The IDNA Polish and Cook Islands exception/wildcard probes agreed. The bank.in and former Bangladesh/Cambodia wildcard probes demonstrate real identity changes outside the Polish ICANN entries. The retain rationale and review gates above still apply.
