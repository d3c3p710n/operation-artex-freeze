# Release verification

Use the checksums below to verify the two downloads in Operation ARTEX Freeze v1.0.2. The [hunt catalog](hunts/README.md) lists the telemetry, SPL and triage notes for each manual search.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| [Manual searches](splunk/artex-manual-searches.conf) | 38,112 | `c62b689c9791f784ae2f4993e781b808ad9f08aa78582be5afcf582492d794ac` |
| [Splunk ML defender app v1.0.2](splunk/artex_ml_detections-1.0.2-defender.tar.gz) | 35,260 | `46eadb4007d08841a0595582e1ac5692ca0a557ade8277d8c5f1a0af0cc1017f` |

## Check a download

Download both files and [SHA256SUMS](splunk/SHA256SUMS) into the same directory, or open the `splunk` directory of a clone. Run `sha256sum -c SHA256SUMS` there. On Windows, run `Get-FileHash -Algorithm SHA256 -Path .\artex*` in PowerShell and compare both hashes with the table above.

## What the adversarial review checked

- **Manual searches.** All 29 displayed SPL blocks match the exported searches, including the cross-source correlation. Every stanza has scheduling disabled. Thresholds, accelerated data models and local field mappings can all affect results.
- **Archive contents and access.** The archive's 15 regular files contain Splunk configurations, documentation and synthetic fixtures. Both operational lookups start with headers only. App-local metadata restricts them to administrators by default. Existing app overrides and user-private objects can change effective access.
- **Execution effects.** None of the 27 app reports starts on an active schedule after a clean install. Reports can write summaries, update the baseline or train models when run. The installation guide identifies the fields optional report 31 sends to the configured model provider.
- **AppInspect.** Local Splunk AppInspect 4.4.0 precert checks on the exact archive returned zero errors and zero failures. One check warned about IP-like strings in synthetic samples and configuration. Another skipped the optional app manifest.

Run the offline checks from the root of the repository with Python 3.

```sh
python -m unittest discover -s tests -v
```

Live Splunk execution, Splunk Cloud vetting and false-positive rates on operational traffic remain unverified.
