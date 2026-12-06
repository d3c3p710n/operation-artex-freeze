# ![Operation ARTEX Freeze — three amber signals trace the fractures in a polar ice field](assets/field-cover.webp)

**A Splunk field guide for the people on the receiving end of ARTEX activity.** Start with a web request, an identity event or a process start. Each of the 29 hunts pairs a search with the logs it needs, a next investigative step and a reason a match might be routine.

[Browse the 29 hunts](hunts/README.md) · [Download the release](https://github.com/d3c3p710n/operation-artex-freeze/releases/tag/v1.0.2)

## Field note · Did anyone get in?

Microsoft counted more than **151,000 failed sign-ins** in one password spray it attributed to Storm-0940. Across that spray, Microsoft saw no successful authentication. That distinction changes which evidence to collect next. [Microsoft investigation](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)

| What you see | Where to look next |
| --- | --- |
| Failures spread across accounts | Count the accounts and destinations in [I2](hunts/identity.md#i2). Then use [I3](hunts/identity.md#i3) to look for a later success **on an account that failed**. |
| A client receives a burst of 403s and 404s | Check path breadth in [W5](hunts/web.md#w5). If your proxy and identity logs agree on the client address, use [CAP](hunts/correlation.md#cap) to see whether sign-in failures followed. |
| A web service starts an unexpected child process | Check the parent, child and host in [E1](hunts/endpoint.md#e1). Compare the timestamp with deployment records and the original request. |

## Put the collection to work

| Artifact | What you get |
| --- | --- |
| [Hunt catalog](hunts/README.md) | 23 numbered victim-side hunts, one cross-source correlation, four cloud follow-ups and one hunt for a monitored ARTEX execution host. |
| [Manual searches](splunk/artex-manual-searches.conf) | 29 saved-search stanzas with scheduling off. For a first run, copy one card's SPL into Splunk Search, map the fields, and select an interval containing a known event. |
| [Splunk ML defender app](https://github.com/d3c3p710n/operation-artex-freeze/releases/download/v1.0.2/artex_ml_detections-1.0.2-defender.tar.gz) | 27 reports for comparing web and identity activity across 15-minute windows. All schedules start inactive on a clean install. Read the [installation and permissions guide](splunk/README.md) before running reports. Built with Mythos 5.2. |

The manual hunts can run independently of the app. Some **app reports** write summaries, update lookups or train models. Optional report 31 sends selected findings and source identifiers to your configured language-model provider when you run it. Production accuracy and false-positive rates remain unmeasured.

[Release verification and checksums](VERIFICATION.md) · [Google incident-response reporting](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) · [FBI FLASH advisory (PDF)](https://www.ic3.gov/CSA/2026/261113.pdf)

## License

The original hunt content, Splunk ML app and accompanying documentation are available under the [MIT License](LICENSE). The reporting linked above remains subject to its publishers’ terms.
