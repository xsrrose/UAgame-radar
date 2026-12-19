# Third-Party Notices

## RadarWindows

`radar/RadarServer/` contains the RadarWindows server/client export available in the local workspace. Its original project license and copyright notice were not present with the export. These files are included for the requested integration but are not relicensed by this repository. Verify redistribution rights with the upstream owner before mirroring or distributing them.

## Item catalogs and armor references

`evidence/items.json`, `evidence/containers.json`, the tables under `evidence/pak-asset-mapping/`, and `evidence/ez-resources/` (decoded item/container catalogs, path catalog and compressed source packs) are derived from game/catalog resources or the Ez_ABINetanalyze export. They are data, not original parser code; retain upstream attribution. The public armor reference includes its source URLs and qualifications in `evidence/armor-reference.json`.

## Dependencies

`tools/vendor/CUE4Parse/SM4.cs` is from CUE4Parse commit `099b91b3b673d59f83026abeb1a4a10746513d3b`. Its Apache-2.0 LICENSE and upstream NOTICE accompany the file. ABI package-header transformation constants originate from that implementation. No captured session keys or private certificate keys are included.

The `radar/RadarServer/www/maps/ABS6` basemap files are the current cloud basemap set used by the Ez_ABINetanalyze frontend. Their extraction provenance and per-file hashes are recorded in that directory's `manifest.json` and `README.md`. The same upstream attribution and third-party ownership apply; this repository does not relicense them. The 3D scenes remain the separate RadarWindows assets documented in `3D/resources/R3D/index.json`.

Python dependency notices are provided by their package maintainers (`pycryptodome`, `cryptography`, `capstone`, and `pytest`). Radar server dependency `uWebSockets.js` is referenced from its upstream Git repository in `radar/RadarServer/package.json`.
