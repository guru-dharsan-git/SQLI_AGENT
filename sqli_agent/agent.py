"""SQL injection agent orchestration."""

from datetime import datetime

from .config import AgentConfig
from .detectors import ALL_DETECTORS
from .payloads import PayloadLibrary
from .reporter import ReportGenerator
from .scanner import Scanner
from .utils import (
    BOLD,
    GREEN,
    RED,
    colored,
    log,
    print_banner,
    severity_colored,
)


class SQLiDetectionAgent:
    """Runs discovery, profiling, staged testing, classification, and reporting."""

    def __init__(self, base_url=None):
        from .utils import HTTPClient

        self.client = HTTPClient(base_url or AgentConfig.BASE_URL)
        self.base_url = self.client.base_url
        self.scanner = Scanner(self.client)
        self.findings = []
        self.scan_metadata = {}
        self.skipped_probes = []
        self.tested_vectors = []
        self.detectors_run = []
        self.start_time = None
        self.end_time = None

    def run(self):
        print_banner()
        self.start_time = datetime.now()
        log.info(f"Scan started at {self.start_time:%Y-%m-%d %H:%M:%S}")
        log.info(f"Target: {colored(self.base_url, BOLD)}")
        log.info(f"Payload probes: {colored(str(PayloadLibrary.total_payload_count()), BOLD)}")
        log.info(f"Detection agents: {colored(str(len(ALL_DETECTORS)), BOLD)}")
        log.info("=" * 62)

        endpoints = self.scanner.discover()
        if not endpoints:
            log.error("No usable REST request templates were discovered.")
            self.end_time = datetime.now()
            self._classify()
            ReportGenerator([], self.scan_metadata).generate_all()
            return []

        self.scanner.profile()
        self._run_detectors()
        self._classify()

        self.end_time = datetime.now()
        self._print_summary()
        ReportGenerator(self.findings, self.scan_metadata).generate_all()
        return self.findings

    def _run_detectors(self):
        log.info(f"\n{colored('PHASE 3: ATTACK & DETECTION', BOLD)}")
        self.detectors_run = [detector.NAME for detector in ALL_DETECTORS]

        for index, detector_class in enumerate(ALL_DETECTORS, 1):
            log.info(
                f"\n  [{index}/{len(ALL_DETECTORS)}] "
                f"{colored(detector_class.NAME, BOLD)}"
            )
            try:
                detector = detector_class(
                    self.client,
                    endpoints=self.scanner.endpoints,
                )
                findings = detector.detect()
                self.findings.extend(findings)
                self.skipped_probes.extend(detector.skipped)
                self.tested_vectors.extend(detector.tested_vectors)
                if not findings:
                    log.info(f"  {colored('[x] Not detected', GREEN)}")
                else:
                    for finding in findings:
                        log.info(
                            f"  {colored('[!] VULNERABLE', RED)} | "
                            f"{severity_colored(finding.severity)} | "
                            f"{finding.endpoint}"
                        )
            except Exception as exc:
                self.findings.extend(getattr(detector, "findings", []))
                self.skipped_probes.extend(getattr(detector, "skipped", []))
                self.tested_vectors.extend(getattr(detector, "tested_vectors", []))
                log.error(f"  Detector failed: {exc}")

    def _classify(self):
        severity_order = {
            "CRITICAL": 0,
            "HIGH": 1,
            "MEDIUM": 2,
            "LOW": 3,
            "INFO": 4,
        }
        unique = {}
        for finding in self.findings:
            key = (finding.vuln_type, finding.endpoint, finding.method)
            unique[key] = finding
        self.findings = sorted(
            unique.values(),
            key=lambda finding: severity_order.get(finding.severity, 5),
        )

        by_severity = {}
        by_type = {}
        for finding in self.findings:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_type[finding.vuln_type] = by_type.get(finding.vuln_type, 0) + 1

        self.scan_metadata = {
            "target": self.base_url,
            "discovery_strategy": "dynamic",
            "scan_start": self.start_time.isoformat(),
            "scan_end": datetime.now().isoformat(),
            "total_endpoints": len(self.scanner.endpoints),
            "total_detectors": len(self.detectors_run),
            "detectors_run": self.detectors_run,
            "total_payloads": PayloadLibrary.total_payload_count(),
            "total_findings": len(self.findings),
            "discovery": self.scanner.get_scan_summary(),
            "tested_vectors": self.tested_vectors,
            "skipped_probes": self.scanner.skipped + self.skipped_probes,
            "by_severity": by_severity,
            "by_type": by_type,
        }

    def _print_summary(self):
        duration = (self.end_time - self.start_time).total_seconds()
        print(f"\n{'=' * 62}")
        print(f"{colored('  SCAN COMPLETE', BOLD)}")
        print(f"{'=' * 62}")
        print(f"  Target:          {self.base_url}")
        print("  Discovery:       dynamic")
        print(f"  Duration:        {duration:.1f} seconds")
        print(f"  Endpoints:       {len(self.scanner.endpoints)}")
        print(f"  Tested vectors:  {len(self.tested_vectors)}")
        print(f"  Findings:        {colored(str(len(self.findings)), BOLD)}")

        if self.findings:
            print(f"\n  {'TYPE':<24} {'SEVERITY':<12} {'ENDPOINT'}")
            print(f"  {'-' * 58}")
            for finding in self.findings:
                print(
                    f"  {finding.vuln_type:<24} "
                    f"{finding.severity:<12} {finding.endpoint}"
                )
        print(f"{'=' * 62}\n")
