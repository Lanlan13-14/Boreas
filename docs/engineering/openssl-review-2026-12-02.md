# Official native backend migration — 2026-12-02

The 2026-12-01 official advisory adds four findings. The previous `a7e57082` development snapshot predates these fixes and must not be reused as an approved fallback.

| Finding | Applicability and response |
| --- | --- |
| CVE-2026-120665 | ECH/HelloRetryRequest hostname verification bypass. Official fix `d04683cbb0b31c64674921d5eaee83bccd515144`; adversarial regression `2a033113a55f5fc1406fb9fb004b07479e9ac157`. No configuration waiver. |
| CVE-2026-120667 | Cached ASN.1 length above `INT_MAX` may truncate an encoding allocation before copy. Official fix `8257d58a42033fd7ea4cc439cddcb0c71a879d47`. No input-size waiver. |
| CVE-2026-123780 | Repeated ClientHellos grow ECH transcript memory even without ECH configuration; default servers are affected. Official fix `e268c987b15c19e01dfb9151fe2083c61be87e40`. `no-quic` does not remove TLS exposure. |
| CVE-2026-120666 | AES-SIV silently ignored AAD after payload. Official fix `429ed93eed02e337ac260d45a583353edab40070`; `no-siv` remains defense in depth, not the patch. |

The selected source is the official **4.1.1 release**, published at `2026-12-01T14:14:19Z`, tag commit `e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39`. The downloaded source SHA-256 is `cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62`, matching both the official SHA-256 file and release API asset digest. `VERSION.dat` has an empty prerelease tag and release date `1 Dec 2026`. The annotated tag's API signature status was `unknown_key`, **not** a verified local signature; digest agreement is not described as signature authentication.

The official `CHANGES.md` includes all four findings, and the API compare from the previous snapshot to the official tag is ahead with all four fixes. Earlier reviewed fixes remain ancestors. Historical snapshot runtime evidence is not transferred to this release.

## Required evidence

All native workflows use the exact official archive and SHA-256. Actions must repeat reduced-build generated/installed header checks, structured configdata, disabled lists, negative SIV/CMS/QUIC registration checks, positive PQ768/ML-DSA/AES-GCM checks, static linkage, real mTLS, full runtime/netns tests and musl/aarch64 builds. The upstream security job additionally runs ECH, ASN.1, EVP and SSL API regressions, as well as the existing DANE/verify/QUIC/PEM/CMS regressions. A later notice remains blocking. Tests of the gate itself include wrong official digest, old vulnerable release, obsolete snapshot, prerelease metadata and future advisory rejection.

## Sources

* https://openssl-library.org/news/secadv/20261201.txt
* https://github.com/openssl/openssl/releases/tag/openssl-4.1.1
* https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz.sha256
* https://github.com/openssl/openssl/compare/a7e57082ccb27330a42f5f116a4e125b13bdcfef...e6d19b7ea82019f3b12f1dc6c291e4d7bda36e39
