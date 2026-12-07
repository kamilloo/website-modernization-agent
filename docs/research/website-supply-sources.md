# Website supply research

Historical discussion shortlist, not a fresh source audit or measured coverage. Verify availability, licence, API terms and sample quality before use.

| Source | Fit / limitation | Priority |
|---|---|---|
| [OSM Overpass](https://overpass-turbo.eu/) | website/contact:website, geographic/category tags; ODbL attribution and reuse; incomplete coverage | P1 |
| [Geofabrik](https://download.geofabrik.de/europe/poland/) | Regional PBF, offline bulk extraction; ODbL | P1 |
| [Overture Places](https://docs.overturemaps.org/guides/places/) | GeoParquet/DuckDB, websites and categories; verify current theme licence | P1 |
| [CEIDG](https://dane.biznes.gov.pl/) | Polish sole proprietorships; conditional contact fields, access/legal limits | P2 |
| [REGON](https://api.stat.gov.pl/Home/RegonApi?lang=pl) | Official enrichment; key/coverage | P2 |
| [KRS](https://prs.ms.gov.pl/krs) | Company verification, not necessarily bulk website enumeration | P2 |
| [Common Crawl](https://index.commoncrawl.org/) | Large URL index; .pl not equivalent to Polish SME | P3 |
| [UltraProspect](https://github.com/maxgfr/ultraprospect) | Aggregator architecture reference; Polish coverage unmeasured | Evaluate |
| [Compabase](https://github.com/ContentWriterco/Compabase-API) | Polish API, website/PKD filters documented in prior review; paid/terms unknown | Evaluate |
| [CompanyHub](https://github.com/jm-sky/company-hub) | Register aggregation, website enumeration unconfirmed | Reference |
| [Open Company Database](https://github.com/Busineessfree/open-company-database) | Sample dataset; prior review reported noncommercial licence; verify | Research only |
| [FirmoweKontakty](https://firmowekontakty.pl/) | Commercial Polish aggregator; request sample; claims not validated | Evaluate |
| [Data Legion](https://huggingface.co/datasets/datalegionai/company-firmographics) | Global domains, geographic limitations; verify commercial terms | Evaluate |
| [BigPicture](https://docs.bigpicture.io/docs/free-datasets/companies/) | Global company/domain data, freshness and licence unknown | Evaluate |

Additional references: [Overture Python](https://github.com/OvertureMaps/overturemaps-py), [Overture data](https://github.com/OvertureMaps/data), [directory scraper](https://github.com/Sirkunle001/directory-scraper), industry chambers and directories. Google Places and commercial directories require explicit storage/reuse review; not default persistent source. No source was downloaded or tested in this baseline.

S01 manual CSV/JSON (P0), S02 OSM, S03 Overture, S04 Geofabrik (P1), S05 CEIDG, S06 REGON, S07 KRS, S08 directories (P2), S09 Common Crawl and S10 commercial imports (P3). Source adapters return WebsiteSeed and are independent of audit tools.

Proposed comparison: 100 sites each from OSM, Overture, Compabase, FirmoweKontakty sample and Data Legion if lawful/available. Start Lubuskie, construction, automotive repair, manufacturing/workshops, professional services. Measure raw and unique yield, reachable rate, SME relevance, category completeness, candidate precision/yield, acquisition cost, source compliance. Samples and rankings are hypotheses, not results.
