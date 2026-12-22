English | [Русский](../../ru/architecture/libs/geodat.md)

# ours-geodat

`libs/geodat` — V2Ray/Xray geodata files: `geosite.dat` (codes, each with its domains) and
`geoip.dat` (codes, each with its address prefixes), protobuf of v2fly's `routercommon.proto` and
Xray's `geodat.proto`.

## Design

- `Selector::parse` — what Xray writes after `geosite:` and `geoip:`: `cn`, `google@cn` (domains with
  every attribute after `@`), `!cn` (addresses outside the prefixes).
- `visit` walks the records of one entry without copying them; `find` collects them into an
  `Entry`; `codes` lists the codes of a file.
- `Reader` reads a file an entry at a time and passes over unwanted entries unread, so no more
  than the largest wanted entry is in memory; `decode` takes what it yields.
- An entry is found by its code without decoding the others: Xray writes the code first.

## Who uses it

`ours-mod-router` (`rule-set-dat`): a rule-set of format `dat`.

## Tests

`src/tests.rs`; fuzz targets `read` and `roundtrip` in `libs/geodat/fuzz`.
