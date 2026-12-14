# M08 dependency, advisory and licensing inventory

Reviewed 2026-12-14. Queried PyPI's version JSON for all 35 non-project locked distributions plus five build-only selections. All 40 responses were available and all reported empty vulnerability lists. The table records the SHA-256 of each exact response. Advisory feeds can lag, so verify upstream and applicable new advisories at release review. No dependency changes were made. Source distribution and wheel hashes remain pinned in `uv.lock`; the build constraints in `pyproject.toml` also apply.

System CPython 3.12.16 uses OpenSSL 3.5.10, the December 2026 security release. Cryptography 51.0.1 uses OpenSSL 4.1.1. CPython uses the PSF license and OpenSSL uses Apache-2.0. The installed certifi 2026.11.20 trust bundle SHA-256 is `bb92c6ac31c92f4f553bffd6bf093db02c858c23e111b0b4df9bafa3fdbe00d1`. Its distribution retains its notices separately from the project wheel. [OpenSSL release notes](https://mirror.openssl-library.org/news/openssl-3.5-notes/) · [Accepted dependency evidence](../research/dependency-register.md)

Project source has no declared distribution license. The existing original technology signature catalogue has a scoped MIT notice. PSL data is MPL-2.0, separate from the BSD-3-Clause tldextract engine, and remains in the engine distribution. The wheel ships the original signature catalogue/notice, registry manifest and qualification rules. IANA XML and independently supplied labels, captures and pilot artifacts are external review inputs. Rights and repository visibility decisions remain with the owner. Distribution rights and a complete human license review are mandatory gates.

| Version and source | License evidence | PyPI response SHA-256 |
|---|---|---|
| [annotated-types 0.8.0](https://pypi.org/pypi/annotated-types/0.8.0/json) | MIT | `a6e8e5b10c8fd2f596bba53e015cd37f6279fb5cec26ce0c5e9968625be4fefa` |
| [anyio 4.16.0](https://pypi.org/pypi/anyio/4.16.0/json) | MIT | `0ea1314e4706d64fe828b76006f7c790b193979f9fb18c6ce416939a89fca1ff` |
| [ast-serialize 0.13.1](https://pypi.org/pypi/ast-serialize/0.13.1/json) | MIT | `9b0729d3fb981e4e2b4bb8c95faddafb64aac14fa31568f1b7c373c9a681cc34` |
| [certifi 2026.11.20](https://pypi.org/pypi/certifi/2026.11.20/json) | MPL-2.0 | `6959a4fa5a31855d093cdd90f5724ea5403dbdcec1402b4b4f00a6825dfdd5f7` |
| [cffi 2.1.1](https://pypi.org/pypi/cffi/2.1.1/json) | MIT-0 | `2255e530e3f80593a354e3d84a29966924d0e10309d1e3a6d50f845ab7d8df66` |
| [charset-normalizer 3.5.3](https://pypi.org/pypi/charset-normalizer/3.5.3/json) | MIT | `d21167f429cd9fe4d65ee4cec6da2c12c46d827d6856d57e55957be0ee1a9fa8` |
| [colorama 0.4.6](https://pypi.org/pypi/colorama/0.4.6/json) | BSD License | `43fb351344384a44c2b7d7fff1c63496b89ac830aea714301525c1f3718addd1` |
| [coverage 7.18.0](https://pypi.org/pypi/coverage/7.18.0/json) | Apache-2.0 | `1d817adae49101ef83eeedc24e2151d75f80820e07612def653b4ff52546a799` |
| [cryptography 51.0.1](https://pypi.org/pypi/cryptography/51.0.1/json) | Apache-2.0 OR BSD-3-Clause | `53f651e6247078b4b1588591b02e090fb6c1155ddbfd29e8c128228af9cec30b` |
| [dnspython 2.9.2](https://pypi.org/pypi/dnspython/2.9.2/json) | ISC | `ebfd66c52097ea571595fd686e8bf123e65b3e408575f727357dae7dd8c10aa1` |
| [filelock 4.4.2](https://pypi.org/pypi/filelock/4.4.2/json) | MIT | `dec118b56eb50b210194b70c19234fba38ea97990c86c9bfe773455eb60e43db` |
| [h11 0.16.0](https://pypi.org/pypi/h11/0.16.0/json) | MIT | `97f4efb9cc00826f0408076983adc1a1e48e8f2cabf403aaf250f724e081440d` |
| [hatchling 1.29.0](https://pypi.org/pypi/hatchling/1.29.0/json) | MIT (accepted dependency inventory; PyPI response omitted classification) | `8121c9acbfc9ef3df714194e15fe646b5f6624fade65f94e1182338077860525` |
| [httpcore 1.0.9](https://pypi.org/pypi/httpcore/1.0.9/json) | BSD-3-Clause | `e26eca5c3d288fe9e6446af9bcbca1038ba688629d5c8a2886c47d74718d87a2` |
| [httpx 0.28.1](https://pypi.org/pypi/httpx/0.28.1/json) | BSD-3-Clause | `d0094038aa98955687867227cf32fc640f2ea0644a505d7741a1e1b77b751038` |
| [idna 3.21](https://pypi.org/pypi/idna/3.21/json) | BSD-3-Clause | `53de150cab9e6c393efa7f85d22a5e776109a60a0c472bc41df9a770d2898f3f` |
| [iniconfig 2.3.1](https://pypi.org/pypi/iniconfig/2.3.1/json) | MIT | `ab4d5df71d2a4f01a0eb418d7809bb22dca3293991a369309f068c07c1471557` |
| [librt 0.17.0](https://pypi.org/pypi/librt/0.17.0/json) | MIT | `0bd1a3cdd5ecc99bfcd4d3fcd92956439e358377ed6a19a077625bc1fc5260cd` |
| [mypy 2.4.1](https://pypi.org/pypi/mypy/2.4.1/json) | MIT | `7a117664785380511fe56aa00829f566616544933e5ab9ea34b4d4a7ffd5da41` |
| [mypy-extensions 1.2.0](https://pypi.org/pypi/mypy-extensions/1.2.0/json) | MIT | `3707b05b06d0b9379d3adf6aea8fa169bdf64a445a3188daaa53c279f0b65451` |
| [packaging 26.0](https://pypi.org/pypi/packaging/26.0/json) | Apache-2.0 OR BSD-2-Clause | `49a5c50c3fa6e6d09364c68b44b608b502caa86bf52c8edaf9d8880925c327c5` |
| [packaging 26.4](https://pypi.org/pypi/packaging/26.4/json) | Apache-2.0 OR BSD-2-Clause | `43555127cd40135ada16366b068cce77e01f3837e4c26113ca553b3847fad4a1` |
| [pathspec 1.0.4](https://pypi.org/pypi/pathspec/1.0.4/json) | Mozilla Public License 2.0 (MPL 2.0) | `5c77a04aa5dc4c9db7a20fee98d3bc9b1eebb0ab16aa5bd5a590e85f193ef4d1` |
| [pathspec 1.1.1](https://pypi.org/pypi/pathspec/1.1.1/json) | Mozilla Public License 2.0 (MPL 2.0) | `24f66829a7f40485bdccfcf32294218b0f4260b289ee4806ab644feb6c194766` |
| [pluggy 1.6.0](https://pypi.org/pypi/pluggy/1.6.0/json) | MIT | `597beede1e3bfb71dcf93f583c52f9b6ff64c7aca4c7cddcf365f0c6d5c0ade8` |
| [pluggy 1.7.0](https://pypi.org/pypi/pluggy/1.7.0/json) | MIT | `9e8f441bba8382eabf6febf386a5b9610cfe0c16b60b96e7b4b1831bd6d96361` |
| [pycparser 3.12](https://pypi.org/pypi/pycparser/3.12/json) | BSD-3-Clause | `e919b291615d54a2328a0da6128cd9d95601ad04d27cec48eeb75e0d57c3b6ad` |
| [pydantic 2.14.4](https://pypi.org/pypi/pydantic/2.14.4/json) | MIT | `5d722dd4d4d25910be858c847dc61d0ca53d641ed016db61da937c8af49e35a9` |
| [pydantic-core 2.50.5](https://pypi.org/pypi/pydantic-core/2.50.5/json) | MIT | `680b0b965140b7d57c09767852ad8cb1687367b17c0c2c9ca96a02a393174d87` |
| [pygments 2.21.0](https://pypi.org/pypi/pygments/2.21.0/json) | BSD-2-Clause | `330104a10adc8a587e3f98f4e207557125ca0c1d489e129334da5acb2b813a03` |
| [pytest 9.2.0](https://pypi.org/pypi/pytest/9.2.0/json) | MIT | `9bfb2ab87f53ac4e1770fb14b2431e5a4a1db5d8bd39189f441b92d8b59e94cc` |
| [pytest-cov 7.1.0](https://pypi.org/pypi/pytest-cov/7.1.0/json) | MIT | `2f14c20e86c2a4aece613433b31653ba37f4dd9dce122c9a66ba13df4d1adbaa` |
| [requests 2.34.2](https://pypi.org/pypi/requests/2.34.2/json) | Apache-2.0 | `8622e50ffd295ed759ec793f2a009172a4ed0204bbc5e948de23111bc3d2aeae` |
| [requests-file 3.0.1](https://pypi.org/pypi/requests-file/3.0.1/json) | Apache 2.0 | `cc0efcfa6302ae7e87276ea1a3f2b5799e78d71c870d2c37dd096616806f3063` |
| [ruff 0.17.6](https://pypi.org/pypi/ruff/0.17.6/json) | MIT | `c4db80e094527f819e1f00947401c6a38de69f9f0813f3cb84dd8c40be7696b9` |
| [tldextract 5.4.0](https://pypi.org/pypi/tldextract/5.4.0/json) | BSD-3-Clause | `6351f4c085a41c07a66f5061479b9c87d1081828472952977260df04268d00a1` |
| [trove-classifiers 2026.1.14.14](https://pypi.org/pypi/trove-classifiers/2026.1.14.14/json) | Apache Software License | `631859ef9323652cf2d589f72be8e2dff8b5f7a0eea0e79cdf02d9ffd5ad109d` |
| [typing-extensions 4.16.0](https://pypi.org/pypi/typing-extensions/4.16.0/json) | PSF-2.0 | `2140da00d62dde967f52d0be0ae28444f1d6a3fe603f52c83c23988c32122d5a` |
| [typing-inspection 0.4.5](https://pypi.org/pypi/typing-inspection/0.4.5/json) | MIT | `5143a2b62f3dcf4202e44c2b48d661a1251059f65fc4a996040278adc4a8c5eb` |
| [urllib3 2.8.0](https://pypi.org/pypi/urllib3/2.8.0/json) | MIT | `5315e7401db3cacccd0c2ce5daf81f752a9cc3614b18c37f2b79930b7159ce2f` |

## Independent review correction

On 2026-12-14, the OSV `querybatch` endpoint returned 40 results for the same 40 exact ecosystem/version pairs and zero matches. SHA-256 of the submitted JSON is `6ad00679fa25272fff16076d502f7861954663fee85f279b62264afe86c025e0`. The response SHA-256 is `bebcf24e02ce1910ecebba1f48a0ef5f4f8954571cf7a174759e2364b5978758`. GitHub global reviewed advisories filtered by `ecosystem=pip`, `is_withdrawn=false`, and the same exact `affects` pairs also returned zero matches. Its JSON SHA-256 is `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`. Both are development source checks, and feed coverage and publication delays limit the conclusions. [OSV API](https://google.github.io/osv.dev/api/) · [GitHub advisory filters](https://docs.github.com/en/rest/security-advisories/global-advisories)

Before authorizing release, refresh all three feeds for the exact build, include Python, OpenSSL and CI action pins in upstream maintainer review, and reconcile advisories against the installed platform, dependency role and reachable project features. For each match, record the identifier, affected range, applicability, severity, handling and reviewer. Any necessary changes need a separately locked and validated build.

Rights review must reconcile the exact wheel and installation inputs with their notices and intended distribution channel. IANA's statement dedicates applicable protocol registry rights under CC0 1.0, with its published scope and limitations. The IANA XML remains a reviewer input. The project still needs the owner's explicit distribution-license decision, confirmation of source contribution and notice obligations, and separate rights for any private evaluation material. The catalogue's scoped MIT notice and the dependency inventory do not grant rights for the project as a whole. [IANA terms and limitations](https://www.iana.org/help/licensing-terms)
