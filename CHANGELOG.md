# Changelog

## 2.0.0

### Breaking change

All baselines now use schema 4. Older files return UNKNOWN. Follow the [upgrade instructions](README.md#upgrade-from-1x) to preserve existing approved records and exclusions.

### Added

- Preview baseline creation and updates without writing files.
- Monitor SPF, DMARC, MTA-STS discovery and TLS reporting with optional per-domain DKIM selectors.
- Compare authoritative SOA serials and check the DNSSEC AD flag through a trusted resolver.
- Bound total runtime to 25 seconds on Linux, including double-resolver checks.
