# S01 — Manual website importer
M02 specification. Local UTF-8 JSON/CSV files only. No DNS, HTTP, URL canonicalization, business verification, network, AI or qualification. Preserve original raw target; reject structurally invalid records, not technically invalid domains (T01 owns that). Country unknown unless supplied; do not infer Poland from TLD or assign country silently. Target market Poland; explicit non-PL metadata should be flagged for later scope review, not silently discarded.

## Formats
Grouped JSON (existing example compatible):
```json
{"groups":[{"group_id":"G001","name":"Construction","websites":["example.com","www.example.com"]},{"group_id":"G002","name":"Services","websites":["example.org","example.com"]}]}
```
Website items may also be objects with website and optional business_name, business_category, pkd_code, country, region, city, source_record_id, source_license. Flat JSON seed input supported as {"seeds":[{"group_id":"G001","group_name":"Construction","website":"example.com"}]} with same row fields as CSV. Exactly one root collection. CSV required headers group_id,group_name,website; optional metadata as above. UTF-8 with optional BOM; standard CSV quoting. Unknown columns/fields may be ignored with warning, never include unneeded personal contact data.

```csv
group_id,group_name,website,business_name,city
G001,Construction,example.com,Example Company,Zielona Góra
G001,Construction,www.example.com,Example Company,Zielona Góra
G002,Services,example.org,Example Services,Sulechów
G002,Services,example.com,Example Company,Zielona Góra
```

## Processing semantics
Preserve input order, first appearance group order, raw website string (including case, scheme and whitespace); whitespace-only invalid. Assign unique UUID per accepted record, UTC collection time, source_id S01, source record identifier supplied or generated from CSV row/JSON path, source location reference. Preserve memberships via containment in WebsiteGroup; no loss from repeated targets. Exact duplicate means identical raw target string, case-sensitive; count distinct accepted raw targets globally and duplicate occurrences = accepted - distinct. Keep all occurrences, including within a group. Distinct hostnames and schemes preserved. Canonical unique audit target count unknown until T01/M07. Repeated group IDs with same name merge in first-seen order; conflicting names reject conflicting records/group rather than overwrite. Reject non-string or blank required values; optional blank metadata -> null. Do not copy entire rejected raw rows into public logs; record location, reason and safe message. Input and output private by default, examples synthetic.

Fatal input: missing/unreadable file, unsupported extension, empty physical file, malformed JSON/CSV structure or required headers missing, invalid root. Explicit empty collections are valid zero-record imports with warning. Malformed individual records produce structured rejections while valid records continue; malformed group envelope is fatal if records cannot be enumerated reliably. Valid group with empty websites retained. If every record rejected, result is partial with exit 3, not success. Count input_records = accepted_records + rejected_records for enumerable records; group count = accepted group structures (including valid empty groups). No audit findings claimed. Fatal input produces no success artifact. Use bounded local parsing and document limits; no implicit network access.

ImportResult: schema version, run ID, source_id, format, started_at UTC, status success/partial, groups, rejected records, warnings, counts (group_count,input_records,accepted_records,rejected_records,distinct_raw_targets,duplicate_occurrences). Example existing fixture: two groups, four accepted records, three distinct raw targets, one duplicate occurrence, zero rejected. Source protocol and schemas in [data contracts](../evidence-and-data-contracts.md).
