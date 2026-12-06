# ARTEX ML Detections 1.0.2

## Operation ARTEX Freeze

Built with Mythos 5.2.

This Splunk app groups web and authentication activity into quarter-hour windows for analyst review. Its app ID is `artex_ml_detections`.

[Installable ML app archive](artex_ml_detections-1.0.2-defender.tar.gz) · [29 manual hunts (.conf)](artex-manual-searches.conf)

## Installation and permissions

Install the app through your Splunk administrator. Install a compatible Splunk AI Toolkit and Python for Scientific Computing add-on separately. Report 24 optionally uses Cisco Deep Time Series Model. The original searches were written for AI Toolkit 6.3.0. Check the version matrix for your deployment.

App objects are scoped to this app and restricted to `admin` and `sc_admin` by default. To delegate access, use your site's detection roles in app-local `metadata/local.meta`. Set read access on the relevant reports and macros and on **both** the lookup definition and the CSV file. Grant the baseline writer write access to the baseline only. Give the reviewer managing labels separate write access to the labels table. Check actual effective permissions from a restricted analyst role as well as the intended operator role.

Provision a dedicated `artex_ml_summary` index (or set `artex_summary_index` to an existing restricted index) and grant the appropriate roles read and write access. Depending on the report, the summary index can include source addresses, sample usernames, client strings, destination names, finding scores and models. Limit role permissions and retention accordingly.

**Upgrading from 1.0.0**

1. Before re-enabling app access, pause prior app schedules and review effective permissions and settings. The app ID is the same. Local saved-search, macro and metadata overrides and user-private objects can take precedence over this release.
2. Restrict both the old baseline CSV and its transform in local metadata and remove prior system-wide exports. As an app administrator run the updated report 01 and inspect the CSV header. The only columns should be `ua_key,first_seen,last_seen,src_count`. An inert schema row ensures even an empty scan rewrites the old file. Hashes can still identify known User-Agents. Replace any user-private or exported copies and handle backups under the site's retention policy.
3. Set the restricted summary index for both readers and writers. Review privileges and retention for an old `summary` index separately. Changing the destination affects future writes. Backfill complete windows as needed.
4. Refit the supervised model on reviewed labels before using report 23. The new model name and finding marker keep source-inferred 1.0.0 classifications out of the new SOC rollup, including when reading older summary data. Recheck effective report settings before restoring selected schedules.

## First use

1. In report 00, verify the client address, request path, User-Agent, HTTP status and one-second timestamps. Identity reports also require source, account, application and authentication outcome.
2. Run reports 90 and 91 against the synthetic fixtures. Inspect the feature comparisons and verify event coverage independently with one known event per feed. The original evaluation used synthetic data. Live Splunk performance, tenant permissions and Splunk Cloud vetting require local verification.
3. Configure data models, source filters, approved source lists and the restricted summary index. Run report 01 for the User-Agent baseline. The normalization and fixture searches operate inside the app.
4. Run reports 02, 03, 04a and 04b to write feature and KPI summaries. Each default search includes exactly one complete quarter-hour, with an ingestion lag of three to six minutes depending on the report. For historical backfill select a wider range including every complete quarter to rebuild. Check report 43 for absent and stale input streams and distinguish an empty findings stream from a missing feature feed.
5. Review local training data before running a model search. Report 30 shows qualifying source windows and the number of distinct windows with supervised classifier hits. Inspect source events and known maintenance or assessment activity before attributing a finding.

**Replay behavior.** Summary indexes append physical records. Reruns, backfills and overlapping jobs can store additional revisions. The app's feature and KPI readers select one logical record per source and quarter or KPI stream and quarter. They use search start time and a stable job tie-breaker, falling back to index time and a row hash on legacy data. Report 43 applies the same ordering. Use these readers for reporting. Counting raw summary records will include revisions.

## Optional supervised classifier

Reports 14 and 15 use the app-local `artex_reviewed_windows.csv` lookup, shipped with a header and no labels. Supply the three columns below. Protect the CSV file and the `artex_reviewed_windows` lookup definition.

| Column | Required value |
| --- | --- |
| `src` | Exact source value used by the feature report. |
| `win` | Window start in Unix seconds, divisible by 900. |
| `label` | `artex` or `benign`, independently reviewed for this source and window. |

Each training or evaluation example must match exactly one reviewed row. Duplicate keys, unsupported labels and unreviewed windows are excluded. All windows from one source use the same split. The first six hexadecimal digits of SHA-256(`src`), treated as an integer modulo 5, determine the fold. Fold 0 is held out for report 15. Reports 14 and 15 each require examples of both classes after filtering. Empty results or a command error with insufficient data do not establish model accuracy. Keep source identities stable and label revisions fixed for the evaluation; retrain after changing them. Review class balance and coverage of deployment conditions before interpreting the confusion matrix. This release uses a separate supervised-model name to prevent reuse of a model trained on source-inferred labels.

## Schedules and optional model calls

The package has 27 reports and zero active schedules on a clean install. Sixteen report stanzas include cron expressions. Thirteen of those have scheduling off and three are disabled with scheduling configured. Local overrides can change these settings. The selected search can write summaries or findings with `collect`, update the baseline with `outputlookup`, or save a learned model with `fit`.

Report 31 is manual. Running it sends source identifiers, client-family names and finding summaries for up to ten sources to the language model configured in the AI Toolkit. It projects only the fields needed for this report before invoking the AI command. Review the provider and data-handling permissions first.

The app archive includes its report catalog at `artex_ml_detections/docs/SEARCH_REFERENCE.md`. Version 1.0.1 introduced revised searches and permissions along with two updated synthetic User-Agent values. Version 1.0.2 retains those searches. The build harness and third-party software are distributed separately by their respective owners.

The original detection content and Splunk ML app are MIT-licensed. Keep the [license notice](../LICENSE) with copies or substantial portions you redistribute. The packaged README and the release downloads include the notice.
