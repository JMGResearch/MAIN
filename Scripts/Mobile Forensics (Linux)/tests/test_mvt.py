"""Reading MVT results, without MVT: alert levels, indicator matches kept apart from MVT's own
heuristics, alerts.json de-duplication, older MVT output, and MVT runs that stopped or skipped data.

The samples follow MVT 2026.x output (records of *_detected.json / alerts.json, console logs
wrapped at 80 columns); RealMvtTests in test_scripts.py checks the same against the real MVT.
"""
import json
import os

import helpers
from mfa import android as A
from mfa.context import Context
from mfa.findings import C_COVERAGE, C_IOC, C_SCANNER, C_SPY, Findings
from mfa.iocs import IOCSet

C2 = "mfa-test-c2.top"
STIX = {"name": "MFA Test Family", "stix2_file_name": "test_indicators.stix2"}


def indicator(value, kind):
    return dict(STIX, value=value, type=kind)


def alert(level, module, message, matched=None, **event):
    """One alert as MVT 2026.x writes it."""
    return {"level": level, "module": module, "message": message, "event_time": "2026-12-10 12:00:00.000",
            "event": event or {"n": 1}, "matched_indicator": matched}


def tsv(*runs):
    """logs/commands.tsv lines: (label, exit status)."""
    return "".join("2026-12-18T05:00:00Z\t2026-12-18T05:00:09Z\trc=%d\t%s\tmvt-x check\n" % (rc, label) for label, rc in runs)


BANNER = ("\n\n        MVT - Mobile Verification Toolkit\n\n        https://mvt.re\n        Version: 2026.12.17\n\n"
          "        You have not yet downloaded any indicators, check the `download-iocs` \ncommand!\n\n\n")
SUMMARY_BOX = ("\u256d" + "\u2500" * 78 + "\u256e\n"
               "\u2502 MVT produced 1 HIGH alerts." + " " * 50 + "\u2502\n"
               "\u2502 MVT produced HIGH or CRITICAL alerts. Only expert review can confirm if the  \u2502\n"
               "\u2570" + "\u2500" * 78 + "\u256f\n")


class MvtResultTests(helpers.TempCase):
    def read(self, files, platform="android"):
        """A case folder holding FILES ({path: text or JSON-able data}), with its MVT results read."""
        case = os.path.join(self.tmp, "case_%d" % len(os.listdir(self.tmp)))
        os.makedirs(os.path.join(case, "logs"))
        for rel, data in files.items():
            p = os.path.join(case, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(data if isinstance(data, str) else json.dumps(data))
        ctx = Context(case, platform, IOCSet(), Findings())
        A.check_mvt_outputs(ctx, "mvt")
        return ctx

    @staticmethod
    def found(ctx, rule):
        return {(f.subject, f.severity): f for f in ctx.f.sorted() if f.rule == rule}

    @staticmethod
    def notes(ctx, area):
        return [(c["status"], c["detail"]) for c in ctx.f.coverage if c["area"] == area]

    # ------------------------------------------------------------ MVT 2026.x results
    def test_levels_indicator_matches_and_heuristics(self):
        pkgs = [alert("CRITICAL", "aqf_packages", "Found a known malicious app com.example.rat",
                      indicator("com.example.rat", "app_ids"), name="com.example.rat"),
                alert("MEDIUM", "aqf_packages", "Found an installed root app com.topjohnwu.magisk", name="com.topjohnwu.magisk"),
                alert("CRITICAL", "aqf_packages", "Package com.example.odd has an unusual installer", name="com.example.odd")]
        procs = [alert("HIGH", "aqf_processes", "Found a process matching a process name indicator: frida-server",
                       indicator("frida-server", "processes"), name="frida-server")]
        other = [alert("LOW", "aqf_files", "Found a file matching a file path indicator: /data/local/tmp/agent",
                       indicator("/data/local/tmp/agent", "file_paths")),
                 alert("INFORMATIONAL", "aqf_getprop", "Security patch level is 2025-01-05")]
        ctx = self.read({
            "mvt/androidqf/info.json": {"mvt_version": "2026.12.17"},
            "mvt/androidqf/command.log": "",
            "mvt/androidqf/aqf_packages_detected.json": pkgs,
            "mvt/androidqf/aqf_processes_detected.json": procs,
            "mvt/androidqf/aqf_misc_detected.json": other,           # records name their module
            "mvt/androidqf/alerts.json": pkgs + procs + other,       # the union of the module files
            "mvt/androidqf/alerts_timeline.csv": '"Event Time","Module","Message","Event"\n',
        })
        det = self.found(ctx, "MVT-DETECTED")
        # an indicator match keeps MVT's level when CRITICAL or HIGH, and is never reported below HIGH
        self.assertEqual(set(det), {("aqf_packages", "CRITICAL"), ("aqf_processes", "HIGH"), ("aqf_files", "HIGH")})
        self.assertTrue(all(f.category == C_IOC for f in det.values()))
        rat = det[("aqf_packages", "CRITICAL")]
        self.assertEqual(rat.title, "MVT check-androidqf matched indicators in aqf_packages (1 CRITICAL record)")
        self.assertIn("[indicator app_ids com.example.rat, MFA Test Family]", rat.evidence[0].text)
        self.assertEqual(rat.evidence[0].file, "mvt/androidqf/aqf_packages_detected.json")
        # MVT's heuristics (no indicator) keep their level, capped at HIGH, and never count as indicator matches
        heur = self.found(ctx, "MVT-ALERT")
        self.assertEqual(set(heur), {("aqf_packages", "MEDIUM"), ("aqf_packages", "HIGH"), ("aqf_getprop", "INFO")})
        self.assertTrue(all(f.category == C_SCANNER for f in heur.values()))
        self.assertTrue(heur[("aqf_packages", "MEDIUM")].title.startswith(
            "MVT check-androidqf MEDIUM alert (aqf_packages): Found an installed root app com.topjohnwu.magisk"))
        self.assertIn("com.example.odd", heur[("aqf_packages", "HIGH")].title)
        for f in det.values():
            self.assertNotIn("magisk", f.detail + " ".join(e.text for e in f.evidence))
        # each record once, although alerts.json repeats them
        self.assertEqual(ctx.inventory["mvt_detected_records"], 6)
        self.assertEqual(sum(len(f.evidence) for f in list(det.values()) + list(heur.values())), 6)
        self.assertEqual(self.notes(ctx, "MVT check-androidqf"), [("ok", "6 alert(s) or flagged record(s)")])
        self.assertFalse(self.found(ctx, "MVT-WARNINGS"))

    def test_module_from_alerts_json(self):
        # a record only in alerts.json is still reported, under the module it names
        ctx = self.read({
            "mvt/backup/command.log": "",
            "mvt/backup/alerts.json": [alert("CRITICAL", "sms", "Found a known malicious URL in an SMS", indicator(C2, "domains")),
                                       {"level": "HIGH", "message": "No module named", "matched_indicator": indicator(C2, "domains")}],
        })
        self.assertEqual(set(self.found(ctx, "MVT-DETECTED")), {("sms", "CRITICAL"), ("alerts", "HIGH")})

    def test_same_module_in_two_checks_stays_apart(self):
        sms = [alert("CRITICAL", "sms", "Found a known malicious URL in an SMS", indicator(C2, "domains"))]
        ctx = self.read({"mvt/backup/sms_detected.json": sms, "mvt/androidqf/sms_detected.json": sms,
                         "mvt/backup/command.log": "", "mvt/androidqf/command.log": ""})
        titles = sorted(f.title for f in ctx.f.sorted() if f.rule == "MVT-DETECTED")
        self.assertEqual(titles, ["MVT check-androidqf matched indicators in sms (1 CRITICAL record)",
                                  "MVT check-backup matched indicators in sms (1 CRITICAL record)"])
        self.assertEqual(ctx.inventory["mvt_detected_records"], 2)

    def test_current_format_warnings_are_about_the_run(self):
        log = (BANNER +
               "               [mvt.ios.modules.backup.backup_info] Running module BackupInfo...\n"
               "WARNING        [mvt.ios.modules.backup.backup_info] This phone is running an \n"
               "outdated iOS version: 16.3 (latest is 27.2.1)\n"
               "WARNING        [mvt] A new version of MVT is available\n"
               "HIGH ALERT     [mvt.ios.modules.backup.manifest] Found mention of domain \n"
               "\"%s\" in a backup file with path: \n"
               "library/webkit/websitedata/localstorage/https_%s_0.localstorage\n" % (C2, C2) + SUMMARY_BOX)
        ctx = self.read({"logs/mvt_check_backup.log": log, "logs/commands.tsv": tsv(("mvt_check_backup", 0)),
                         "mvt/backup/command.log": "",
                         "mvt/backup/manifest_detected.json": [alert("HIGH", "manifest", "Found mention of domain",
                                                                     indicator(C2, "domains"))]}, platform="ios")
        warn = self.found(ctx, "MVT-WARNINGS")
        self.assertEqual(list(warn), [("", "INFO")])
        w = warn[("", "INFO")]
        self.assertEqual(w.category, C_COVERAGE)
        self.assertEqual(w.title, "MVT printed 1 warning(s)")
        self.assertIn("This phone is running an outdated iOS version: 16.3 (latest is 27.2.1)", w.detail)
        self.assertNotIn("MVT produced", w.detail)
        self.assertEqual(self.notes(ctx, "MVT check-backup"), [("ok", "1 alert(s) or flagged record(s)")])

    # ------------------------------------------------------------ older MVT results
    def test_legacy_records_and_warnings(self):
        # older MVT wrote only the flagged records (no level) and printed its heuristics as warnings
        log = ("INFO     [mvt.android.modules.backup.sms] Running module SMS\n"
               "WARNING  [mvt.android.modules.backup.sms] Found a known suspicious domain %s\n"
               "WARNING  [mvt.android.modules.adb.packages] Found an installed package related to rooting: com.topjohnwu.magisk\n"
               "WARNING  [mvt.android.cmd_check_bugreport] Unable to find persist.sys.timezone, assuming UTC\n" % C2)
        ctx = self.read({
            "logs/mvt_check_backup.log": log,
            "mvt/backup/command.log": "",
            "mvt/backup/sms_detected.json": [{"address": "+15550100", "body": "https://%s/x" % C2,
                                              "matched_indicator": {"value": C2, "type": "domains"}}],
            "mvt/backup/processes_detected.json": [{"proc_name": "bh", "pid": 4242}],
        })
        det = self.found(ctx, "MVT-DETECTED")
        self.assertEqual(set(det), {("sms", "CRITICAL"), ("processes", "CRITICAL")})
        self.assertEqual(det[("sms", "CRITICAL")].title, "MVT check-backup matched indicators in sms (1 record)")
        self.assertEqual(det[("processes", "CRITICAL")].title, "MVT check-backup flagged records in processes (1 record)")
        self.assertFalse(self.found(ctx, "MVT-ALERT"))
        warn = self.found(ctx, "MVT-WARNINGS")
        self.assertEqual(list(warn), [("", "MEDIUM")])
        w = warn[("", "MEDIUM")]
        self.assertEqual(w.category, C_SPY)
        self.assertEqual(w.title, "MVT reported 2 warning(s)")        # the timezone warning is noise
        self.assertIn("com.topjohnwu.magisk", w.detail)
        self.assertEqual([e.line for e in w.evidence], [2, 3])

    # ------------------------------------------------------------ how each MVT run ended
    def test_failed_run_is_reported_missing(self):
        full = "/srv/cases/" + "phone_" * 11 + "/backup/00008110-001234567890801E"
        log = (BANNER + "FATAL          [mvt.ios.cmd_check_backup] \n" + full[:80] + "\n" + full[80:] +
               " does not appear to be an iTunes backup folder. Expected\nManifest.db and Info.plist.\n")
        ctx = self.read({"logs/mvt_check_backup.log": log,
                         "logs/commands.tsv": tsv(("mvt_check_backup", 1), ("mvt_check_sysdiagnose", 0)),
                         "mvt/backup/command.log": "", "mvt/sysdiagnose/command.log": ""}, platform="ios")
        notes = self.notes(ctx, "MVT check-backup")
        self.assertEqual(len(notes), 1, notes)     # no "ok" note for a run that stopped
        status, detail = notes[0]
        self.assertEqual(status, "missing")
        self.assertIn("(rc=1)", detail)
        # the path rich folded at 80 columns is joined back without a space; words keep theirs
        self.assertIn(full + " does not appear to be an iTunes backup folder. Expected Manifest.db and Info.plist.", detail)
        self.assertEqual(self.notes(ctx, "MVT check-sysdiagnose"), [("ok", "0 alert(s) or flagged record(s)")])

    def test_exit_status_without_fatal_line(self):
        # the script's label, log name and MVT's folder differ for intrusion logs
        ctx = self.read({"logs/commands.tsv": tsv(("mvt_check_intrusion", 2)),
                         "logs/mvt_check_intrusion_logs.log": "               [mvt.android] Checking\n",
                         "mvt/intrusion_logs/command.log": ""})
        self.assertEqual(self.notes(ctx, "MVT check-intrusion_logs"),
                         [("missing", "MVT did not finish (rc=2): see logs/mvt_check_intrusion_logs.log")])

    def test_fatal_line_without_exit_status(self):
        for label in ("FATAL         ", "CRITICAL      "):     # MVT 2026.x and older MVT
            with self.subTest(label=label):
                ctx = self.read({"logs/mvt_check_bugreport.log": label + "[mvt.android.cmd_check_bugreport] Unable to open the bugreport\n"})
                self.assertEqual(self.notes(ctx, "MVT check-bugreport"),
                                 [("missing", "MVT did not finish (error): Unable to open the bugreport")])

    def test_no_modules_loaded_is_partial(self):
        log = (BANNER +
               "WARNING        [mvt] No forensic sysdiagnose modules have been loaded: MVT's own\n"
               "SysdiagnoseInfo module only records the device details. Install a module package\n"
               "or load a module that declares supported_commands = ((\"ios\", \n"
               "\"check-sysdiagnose\"),) to check the sysdiagnose.\n"
               "               [mvt.ios.cmd_check_sysdiagnose] Parsing sysdiagnose archive. This\n"
               "might take a while...\n")
        ctx = self.read({"logs/mvt_check_sysdiagnose.log": log, "logs/commands.tsv": tsv(("mvt_check_sysdiagnose", 0)),
                         "mvt/sysdiagnose/command.log": ""}, platform="ios")
        notes = dict(self.notes(ctx, "MVT check-sysdiagnose"))
        self.assertIn("No forensic sysdiagnose modules have been loaded", notes.get("partial", ""))
        self.assertIn("supported_commands = ((\"ios\", \"check-sysdiagnose\"),)", notes["partial"])
        self.assertIn("ok", notes)        # the run itself finished
        self.assertFalse(self.found(ctx, "MVT-WARNINGS"))

    def test_console_log_records(self):
        path = os.path.join(self.tmp, "console.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(BANNER +
                     "\x1b[33mWARNING\x1b[0m        [mvt] Colour codes are removed\n"
                     "               [mvt.android.modules.backup.sms] Running module SMS\n"
                     "CRITICAL ALERT [mvt.android.modules.backup.sms] Found a known malicious URL \n"
                     "https://%s/p/7 in an SMS\n"
                     "\n"
                     "text after a blank line is not a continuation\n"
                     "LOW ALERT      [mvt.android.modules.adb.settings] Setting\n" % C2 + SUMMARY_BOX)
        recs = A._mvt_log_records(path)
        self.assertEqual([(lvl, msg) for _n, lvl, msg in recs], [
            ("WARNING", "Colour codes are removed"),
            ("INFO", "Running module SMS"),
            ("CRITICAL ALERT", "Found a known malicious URL https://%s/p/7 in an SMS" % C2),
            ("LOW ALERT", "Setting")])
        self.assertEqual(recs[2][0], BANNER.count("\n") + 3)

    # ------------------------------------------------------------ missing or broken results
    def test_unreadable_results(self):
        ctx = self.read({"mvt/backup/sms_detected.json": "{not json", "mvt/backup/command.log": ""})
        notes = self.notes(ctx, "MVT results")
        self.assertEqual(len(notes), 1, notes)
        self.assertEqual(notes[0][0], "partial")
        self.assertIn("mvt/backup/sms_detected.json unreadable", notes[0][1])

    def test_no_results(self):
        ctx = self.read({})
        self.assertEqual(self.notes(ctx, "MVT results"), [("missing", "no MVT output folder")])
        self.assertEqual(ctx.inventory["mvt_detected_records"], 0)
        self.assertFalse([f for f in ctx.f.sorted() if f.rule.startswith("MVT-")])


if __name__ == "__main__":
    import unittest
    unittest.main()
