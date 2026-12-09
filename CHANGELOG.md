# Changelog

## Release 0.2.0 (2026-12-09)

- Content of a sighting cut to `max_content_length` now ends with a marker such as
  `[truncated: 4955 of 18342 characters shown]`, so that consumers (e.g. an LLM on the
  Vulnerability-Lookup side) know it is incomplete and how much is missing.

## Release 0.1.0 (2026-12-02)

First prototype: polls a public-inbox archive (by default https://lore.kernel.org/all)
with [liblore](https://git.kernel.org/pub/scm/utils/liblore/liblore.git/about/) and
pushes the vulnerability identifiers found in the messages as sightings to
Vulnerability-Lookup.
