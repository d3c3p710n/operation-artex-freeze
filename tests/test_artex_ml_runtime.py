"""Offline checks of the installable ARTEX defender edition. No Splunk instance is required."""

import configparser
import csv
import hashlib
import io
import math
import re
import statistics
import tarfile
import unittest
from collections import defaultdict
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "splunk/artex_ml_detections-1.0.2-defender.tar.gz"
APP = "artex_ml_detections"


class RuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {}
        with tarfile.open(ARCHIVE, "r:gz") as archive:
            for member in archive:
                parts = PurePosixPath(member.name).parts
                if not parts or parts[0] != APP or ".." in parts:
                    raise ValueError(f"Unexpected member path {member.name!r}")
                if member.isdir():
                    continue
                if not member.isfile() or member.mode & 0o111 or member.size > 256 * 1024:
                    raise ValueError(f"Unexpected member type, access or size for {member.name!r}")
                name = "/".join(parts[1:])
                if name in cls.files or PurePosixPath(name).suffix not in {".md", ".xml", ".conf", ".meta", ".csv"}:
                    raise ValueError(f"Duplicate or unsupported member {name!r}")
                cls.files[name] = archive.extractfile(member).read().decode("utf-8")

        cls.macros = cls.config("default/macros.conf")
        searches = cls.config("default/savedsearches.conf")
        cls.reports = {section.split(" - ")[1]: searches[section] for section in searches}

    @classmethod
    def config(cls, path):
        config = configparser.RawConfigParser()
        config.read_string(cls.files[path])
        return {name: dict(config[name]) for name in config.sections()}

    def csv_rows(self, name):
        return list(csv.DictReader(io.StringIO(self.files[f"lookups/{name}.csv"])))

    def test_manifest_reports_and_no_active_schedules(self):
        manifest = self.config("default/app.conf")
        self.assertEqual(manifest["package"]["id"], APP)
        self.assertEqual(manifest["launcher"]["version"], "1.0.2")
        self.assertEqual(manifest["id"]["version"], manifest["launcher"]["version"])
        self.assertIn((ROOT / "LICENSE").read_text(encoding="utf-8").strip(), self.files["README.md"])
        self.assertEqual(len(self.reports), 27)
        self.assertIn("Mythos 5.2", self.files["README.md"])
        enabled = {key for key, settings in self.reports.items() if settings.get("enablesched") == "1"}
        self.assertEqual(enabled, {"24", "25", "30"})
        self.assertTrue(all(self.reports[key]["disabled"] == "1" for key in enabled))
        self.assertEqual(sum("cron_schedule" in report for report in self.reports.values()), 16)

    def test_production_lookups_are_private_and_ship_without_samples_or_labels(self):
        transforms = self.config("default/transforms.conf")
        # ConfigParser treats an unnamed Splunk [] stanza as invalid INI.
        acl = configparser.RawConfigParser()
        acl.read_string(self.files["metadata/default.meta"].replace("[]", "[app_root]"))
        schemas = {
            "artex_ua_baseline": {"ua_key", "first_seen", "last_seen", "src_count"},
            "artex_reviewed_windows": {"src", "win", "label"},
        }
        for lookup, fields in schemas.items():
            filename = transforms[lookup]["filename"]
            rows = csv.DictReader(io.StringIO(self.files[f"lookups/{filename}"]))
            self.assertEqual(set(rows.fieldnames), fields, lookup)
            self.assertEqual(list(rows), [], lookup)
            for section in (f"transforms/{lookup}", f"lookups/{filename}"):
                self.assertEqual(acl[section]["export"], "none", section)
                access = re.fullmatch(r"\s*read\s*:\s*\[([^\]]+)\]\s*,\s*write\s*:\s*\[([^\]]+)\]\s*", acl[section]["access"])
                self.assertIsNotNone(access, section)
                for roles in access.groups():
                    self.assertEqual({r.strip() for r in roles.split(",")}, {"admin", "sc_admin"})
        writer = self.reports["01"]["search"]
        before, after = writer.rsplit("| outputlookup ", maxsplit=1)
        self.assertIn("artex_ua_baseline", after)
        self.assertNotIn("ua_sample", before)
        # Restrict what is retained even when upgrading a populated legacy lookup.
        projection = re.findall(r"\|\s*(?:fields|table)\s+([^|]+)", before)
        self.assertTrue(projection, "report 01 must project the public lookup schema")
        self.assertEqual(set(projection[-1].split()), schemas["artex_ua_baseline"])
        self.assertLess(before.rindex("inputlookup append=true artex_ua_baseline"), before.rindex(projection[-1]))
        self.assertIn("old baseline CSV", self.files["README.md"])
        self.assertIn("ua_key,first_seen,last_seen,src_count", self.files["README.md"])
        marker = re.search(r'append \[\| makeresults \| eval ua_key="([^"]+)", first_seen=0, last_seen=0, src_count=0', before)
        self.assertIsNotNone(marker, "an empty, successful refresh must also scrub a previous schema")
        self.assertNotRegex(marker[1], r"^u[0-9a-f]{32}$")
        self.assertIn("createinapp=true", after)

    def test_surviving_fixture_windows_and_metric_totals(self):
        for dataset, minimum in [("web", 30), ("auth", 20)]:
            with self.subTest(dataset=dataset):
                stem = f"artex_selftest_{dataset}"
                rows = self.csv_rows(stem)
                expected = self.csv_rows(f"{stem}_expected")
                buckets = defaultdict(list)
                for row in rows:
                    if row["src"]:
                        source = re.sub(r"[^A-Za-z0-9.:_-]", "?", row["src"])
                        bucket = int(row["t"]) // 900 * 900
                        buckets[bucket, source].append(row)
                keys = {key for key, events in buckets.items() if sum(int(r["count"]) for r in events) >= minimum}
                self.assertEqual(keys, {(int(row["win"]), row["src"]) for row in expected})
                report = self.reports["90" if dataset == "web" else "91"]["search"]
                self.assertIn(f"inputlookup {stem}.csv", report)
                self.assertIn(f"inputlookup append=true {stem}_expected.csv", report)
                metrics_per_window = len(set(expected[0]) - {"win", "src"})
                self.assertIn(f"total_checks={len(expected) * metrics_per_window}", report)
                for row in expected:
                    events = buckets[int(row["win"]), row["src"]]
                    count = sum(int(event["count"]) for event in events)
                    times = {int(event["t"]) for event in events}
                    metrics = {"first_t": min(times), "last_t": max(times), "pipeline_ok": 1}
                    if dataset == "web":
                        status = [event for event in events if event["status"].replace(".", "", 1).isdigit()]
                        metrics.update(
                            reqs=count,
                            c404=sum(int(event["count"]) for event in status if float(event["status"]) == 404),
                            c4xx=sum(int(event["count"]) for event in status if 400 <= float(event["status"]) < 500),
                            c_post=sum(int(event["count"]) for event in events if event["http_method"].upper() == "POST"),
                            dest_count=len({event["dest"] for event in events}),
                        )
                    else:
                        ordered = sorted(times)
                        gaps = [b - a for a, b in zip(ordered, ordered[1:])]
                        mean = statistics.mean(gaps) if gaps else 0.0
                        deviation = statistics.pstdev(gaps) if gaps else 0.0
                        gap_cv = deviation / mean if mean else 1.0
                        regularity = 1 - min(1, gap_cv)
                        users = len({event["user"] or "(none)" for event in events})
                        failures = sum(int(event["count"]) for event in events if event["action"] == "failure")
                        span = ordered[-1] - ordered[0] + 1
                        spray_score = 100 * regularity * min(1, users / 10) * min(1, count / 50) * failures / count
                        metrics.update(
                            attempts=count, active_secs=len(times), failures=failures,
                            successes=sum(int(event["count"]) for event in events if event["action"] == "success"),
                            user_count=users, app_count=len({event["app"] or "(none)" for event in events}),
                            gap_avg=mean, gap_sd=deviation, gap_cv=gap_cv, span_secs=span, duty=len(times) / span,
                            cadence_regularity=regularity, fail_ratio=failures / count,
                            log_attempts=math.log1p(count), spray_score=round(spray_score, 1),
                        )
                    for field, value in metrics.items():
                        self.assertAlmostEqual(float(row[field]), value, delta=0.00001, msg=(dataset, row["src"], row["win"], field))

    def test_optional_ai_report_is_manual_and_limits_what_reaches_the_prompt(self):
        users = [key for key, report in self.reports.items() if re.search(r"\|\s*ai\s+", report["search"])]
        self.assertEqual(users, ["31"])
        self.assertEqual(self.reports["31"]["enablesched"], "0")
        query = self.reports["31"]["search"]
        before, after = re.split(r"\|\s*ai\s+", query, maxsplit=1)
        self.assertIn("head 10", before)
        self.assertIn("{facts}", after)
        self.assertIn("src", before)
        self.assertIn("ua_families", before)
        self.assertNotRegex(before, r"\b(?:ua_sample|user_sample|tool_ua_sample|dest_sample|http_user_agent)\b")
        self.assertEqual(set(before.rsplit("| table ", 1)[1].split()), {"src", "tier", "windows", "models", "facts"})
        self.assertNotIn("collect ", after)

    def test_builder_defaults_include_one_whole_quarter_at_every_launch_minute(self):
        complete = self.macros["artex_complete_windows_only"]["definition"].replace(" ", "")
        self.assertIn("floor(_time/900)*900", complete)
        self.assertIn("win_chk>=info_min_time", complete)
        self.assertIn("(win_chk+900)<=info_max_time", complete)
        for key in ("02", "03", "04a", "04b"):
            report = self.reports[key]
            self.assertIn("`artex_complete_windows_only`", report["search"])
            offsets = [int(re.fullmatch(r"-(\d+)m@m", report[f"dispatch.{bound}_time"])[1]) for bound in ("earliest", "latest")]
            scheduled_minute = int(report["cron_schedule"].split("-", 1)[0])
            scheduled_windows = []
            for minute in range(24 * 60):
                start, end = (minute - offset for offset in offsets)
                first_full = -(-start // 15) * 15
                windows = list(range(first_full, end - 14, 15))
                self.assertEqual(len(windows), 1, (key, minute, start, end))
                self.assertEqual(windows[0] + 15, end // 15 * 15)
                if minute % 15 == scheduled_minute:
                    scheduled_windows += windows
            self.assertEqual(len(set(scheduled_windows)), 96, key)
            self.assertTrue(all(b == a + 15 for a, b in zip(scheduled_windows, scheduled_windows[1:])))

    def test_repeated_builds_are_reconciled_before_aggregation_and_health_check(self):
        for key in ("02", "03", "04a", "04b", "20", "21", "22", "23"):
            self.assertIn("`artex_stamp_build` | collect", self.reports[key]["search"])
        stamp = self.macros["artex_stamp_build"]["definition"]
        self.assertIn("artex_build_time=info_search_time", stamp)
        self.assertIn("artex_build_id=sha256(info_sid)", stamp)
        order = self.macros["artex_revision_order"]["definition"]
        self.assertIn("coalesce(tonumber(artex_build_time),_indextime,_time)", order)
        self.assertIn("coalesce(artex_build_id,sha256(_raw))", order)
        for name, keys in [
            ("artex_web_features_read", "win src"), ("artex_auth_features_read", "win src"),
            ("artex_kpi_read", "_time kpi_set"), ("artex_rollup", "win src model"),
            ("43", "stream bucket entity detector"),
        ]:
            query = self.reports["43"]["search"] if name == "43" else self.macros[name]["definition"]
            dedup = f"dedup {keys} sortby -num(artex_revision) -str(artex_revision_id)"
            self.assertLess(query.index("`artex_revision_order`"), query.index(dedup), name)
            if "| stats " in query:
                self.assertLess(query.index(dedup), query.index("| stats "), name)
        health = self.reports["43"]["search"]
        self.assertRegex(health, r'append\s*\[\| makeresults')
        streams = re.search(r'eval stream=split\("([^"]+)",","\)', health)[1].split(",")
        self.assertEqual(set(streams), {
            "artex_ml_web_features", "artex_ml_auth_features", "artex_ml_kpi:web",
            "artex_ml_kpi:auth", "artex_ml_findings",
        })
        self.assertIn("logical_rows=coalesce(logical_rows,0)", health)
        self.assertRegex(health, r'logical_rows=0 AND stream="artex_ml_findings","[^"]+"')
        self.assertRegex(health, r'logical_rows=0,"No data')

    def test_classifier_agreement_counts_only_distinct_positive_classifier_windows(self):
        query = self.macros["artex_rollup"]["definition"]
        rule = re.search(r'dc\(eval\(if\(model="([^"]+)",win,null\(\)\)\)\) as (\w+)', query)
        self.assertIsNotNone(rule)
        marker, field = rule.groups()
        old_marker = "M3_web_supervised"
        self.assertNotEqual(marker, old_marker)
        self.assertIn(f'model="{marker}"', self.reports["23"]["search"])
        self.assertIn(f'where NOT match(model,"^M3_") OR model="{marker}"', query)
        self.assertIn(f'mvfind(models,"^{marker}$")', query)
        threshold = int(re.search(rf'{field}>=(\d+),"high"', query)[1])
        self.assertNotRegex(query, r'has_m3=1 AND windows')
        def has_agreement(rows):
            return len({win for win, model in rows if model == marker}) >= threshold
        self.assertFalse(has_agreement([(0, marker), (900, "A1_auth")]))
        self.assertFalse(has_agreement([(0, old_marker), (900, marker)]))
        self.assertFalse(has_agreement([(0, marker), (0, marker)]))
        self.assertTrue(has_agreement([(0, marker), (900, marker)]))
        self.assertIn(field, self.reports["30"]["search"])

    def test_classifier_uses_reviewed_window_labels_and_holds_out_entire_sources(self):
        examples = self.macros["artex_reviewed_examples"]["definition"]
        self.assertIn("inputlookup append=true artex_reviewed_windows", examples)
        self.assertIn("count(eval(artex_feature_row=0)) as review_rows", examples)
        self.assertIn("reviewed_label by src win", examples)
        self.assertRegex(examples, r'artex_feature_row=1 AND review_rows=1 AND in\(reviewed_label,"artex","benign"\)')
        self.assertIn("label=reviewed_label", examples)
        self.assertRegex(examples, r"win%900=0")
        fold = re.search(r"source_fold=tonumber\(substr\(sha256\(src\),1,(\d+)\),16\)%(\d+)", examples)
        digits, buckets = map(int, fold.groups())
        folds = {int(hashlib.sha256(f"192.0.2.{i}".encode()).hexdigest()[:digits], 16) % buckets for i in range(1, 255)}
        self.assertEqual(folds, set(range(buckets)))
        self.assertGreater(buckets, 1)
        for key, split in [("14", "source_fold!=0"), ("15", "source_fold=0")]:
            query = self.reports[key]["search"]
            self.assertIn("`artex_reviewed_examples`", query)
            self.assertIn(f"where {split}", query)
            self.assertIn("eventstats dc(label) as classes | where classes=2", query)
            self.assertNotRegex(query, r'artex_lab_(?:holdout_)?srcs|label=if\(')
        model = re.search(r"into app:(\w+)", self.reports["14"]["search"])[1]
        self.assertNotEqual(model, "artex_web_rf", "a legacy source-labeled classifier must not silently survive the upgrade")
        for key in ("15", "23"):
            self.assertRegex(self.reports[key]["search"], rf"\bapply {model}\b")


if __name__ == "__main__":
    unittest.main()
