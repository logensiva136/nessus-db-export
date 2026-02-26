#!/usr/bin/env python3
"""
Nessus Scan Exporter v3
========================
Exports all Nessus scan results in .nessus (XML/DB) format.
Files are saved in folders matching your Nessus folder names for easy migration.

KEY FIXES:
  1. Uses integer 'file' ID (not hex 'token') for per-scan status/download endpoints.
  2. Always waits an initial 5s before first status check (Nessus needs generation time).
  3. Polls with exponential backoff: 5s → 10s → 15s → 20s (cap 20s) between checks.
  4. Falls back to global /tokens/{token}/status endpoint if per-scan check fails.
  5. Max wait is 10 minutes per scan (large scans can take a long time to generate).
"""

import os
import sys
import time
import json
import argparse
import requests
import urllib3
from pathlib import Path

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------
INITIAL_WAIT_SEC   = 5    # wait before FIRST status check (Nessus needs warmup)
POLL_INTERVAL_SEC  = 5    # starting poll interval
POLL_MAX_SEC       = 20   # cap on poll interval (exponential backoff plateaus here)
POLL_TIMEOUT_SEC   = 600  # max total wait per scan (10 min — large scans need it)


class NessusExporter:

    def __init__(self, host: str, port: int, access_key: str, secret_key: str,
                 verify_ssl: bool = False):
        self.base_url = f"https://{host}:{port}"
        self.headers  = {
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
            "Content-Type": "application/json",
            "Accept":       "application/json",
        }
        self.session         = requests.Session()
        self.session.verify  = verify_ssl

    # ------------------------------------------------------------------
    # Low-level HTTP helpers
    # ------------------------------------------------------------------

    def _get(self, endpoint: str, stream: bool = False):
        resp = self.session.get(
            f"{self.base_url}{endpoint}",
            headers=self.headers,
            stream=stream,
        )
        resp.raise_for_status()
        return resp

    def _post(self, endpoint: str, payload: dict = None):
        resp = self.session.post(
            f"{self.base_url}{endpoint}",
            headers=self.headers,
            json=payload or {},
        )
        resp.raise_for_status()
        return resp

    # ------------------------------------------------------------------
    # Nessus API wrappers
    # ------------------------------------------------------------------

    def get_folders(self) -> list:
        return self._get("/folders").json().get("folders", [])

    def get_scans(self, folder_id: int = None) -> list:
        params = f"?folder_id={folder_id}" if folder_id is not None else ""
        return self._get(f"/scans{params}").json().get("scans") or []

    def request_export(self, scan_id: int) -> tuple[int, str]:
        """
        POST /scans/{id}/export  →  { "file": <int>, "token": "<hex>" }

        Returns (file_id: int, token: str)
          - file_id  → integer, used with per-scan status/download endpoints
          - token    → hex string, used with global /tokens/{token}/status endpoint
        """
        data = self._post(f"/scans/{scan_id}/export", {"format": "nessus"}).json()

        file_id = data.get("file")
        token   = data.get("token", "")

        if not file_id:
            raise ValueError(
                f"Nessus export for scan {scan_id} returned no 'file' ID. "
                f"Raw response: {data}"
            )
        return int(file_id), str(token)

    def _status_via_scan_endpoint(self, scan_id: int, file_id: int) -> str:
        """Primary: GET /scans/{id}/export/{file_id}/status"""
        try:
            data = self._get(f"/scans/{scan_id}/export/{file_id}/status").json()
            return data.get("status", "")
        except requests.HTTPError:
            return ""   # caller will try fallback

    def _status_via_token_endpoint(self, token: str) -> str:
        """Fallback: GET /tokens/{token}/status  (global endpoint)"""
        try:
            data = self._get(f"/tokens/{token}/status").json()
            return data.get("status", "")
        except requests.HTTPError:
            return ""

    def wait_until_ready(self, scan_id: int, file_id: int, token: str,
                         scan_name: str = "") -> None:
        """
        Poll Nessus until the export file is ready to download.

        Strategy:
          1. Sleep INITIAL_WAIT_SEC before the FIRST check (Nessus needs this).
          2. Check per-scan endpoint first; fall back to global token endpoint.
          3. Exponential backoff on the poll interval (cap at POLL_MAX_SEC).
          4. Raise TimeoutError if not ready within POLL_TIMEOUT_SEC.
        """
        # --- Initial generation delay ---
        print(f" [waiting {INITIAL_WAIT_SEC}s for Nessus to generate]", end="", flush=True)
        time.sleep(INITIAL_WAIT_SEC)

        waited   = INITIAL_WAIT_SEC
        interval = POLL_INTERVAL_SEC

        while waited < POLL_TIMEOUT_SEC:
            # Try primary endpoint first
            status = self._status_via_scan_endpoint(scan_id, file_id)

            # If primary failed or returned empty, try global token endpoint
            if not status and token:
                status = self._status_via_token_endpoint(token)

            if status == "ready":
                return   # ✓ good to download

            if status in ("error", "failed"):
                raise RuntimeError(
                    f"Nessus reported export failure for scan {scan_id} "
                    f"(status='{status}')"
                )

            # Still generating — show progress dot with elapsed time
            print(f".", end="", flush=True)

            time.sleep(interval)
            waited   += interval
            interval  = min(interval + 5, POLL_MAX_SEC)   # backoff

        raise TimeoutError(
            f"Export of '{scan_name}' (id={scan_id}) timed out after "
            f"{POLL_TIMEOUT_SEC}s. Nessus may still be generating it."
        )

    def download(self, scan_id: int, file_id: int) -> bytes:
        return self._get(f"/scans/{scan_id}/export/{file_id}/download",
                         stream=True).content

    # ------------------------------------------------------------------
    # Filesystem helpers
    # ------------------------------------------------------------------

    @staticmethod
    def safe_name(name: str) -> str:
        keep = set(" -_.()")
        return "".join(c if (c.isalnum() or c in keep) else "_" for c in name).strip()

    # ------------------------------------------------------------------
    # Main export orchestration
    # ------------------------------------------------------------------

    def export_all(self, output_dir: str,
                   folder_filter: str = None,
                   scan_filter:   str = None) -> dict:

        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)

        print(f"\n{'='*62}")
        print(f"  Nessus Scan Exporter  v3")
        print(f"  Host   : {self.base_url}")
        print(f"  Output : {out.resolve()}")
        print(f"{'='*62}\n")

        folders = self.get_folders()
        print(f"[+] Found {len(folders)} folder(s) on Nessus")

        if folder_filter:
            folders = [f for f in folders
                       if folder_filter.lower() in f["name"].lower()]
            print(f"[+] Filtered to {len(folders)} folder(s) matching '{folder_filter}'")

        stats      = {"total": 0, "success": 0, "skipped": 0, "failed": 0}
        export_log = []

        for folder in folders:
            folder_id   = folder["id"]
            folder_name = folder["name"]
            folder_dir  = out / self.safe_name(folder_name)

            scans = self.get_scans(folder_id=folder_id)
            if not scans:
                print(f"\n  [~] '{folder_name}' — empty, skipping")
                continue

            if scan_filter:
                scans = [s for s in scans
                         if scan_filter.lower() in s.get("name", "").lower()]
            if not scans:
                continue

            print(f"\n[📁] {folder_name}  ({len(scans)} scan(s))")
            folder_dir.mkdir(parents=True, exist_ok=True)

            for scan in scans:
                scan_id     = scan["id"]
                scan_name   = scan.get("name", f"scan_{scan_id}")
                scan_status = scan.get("status", "unknown")
                out_file    = folder_dir / f"{self.safe_name(scan_name)}.nessus"

                stats["total"] += 1

                # ── skip scans with no results ──────────────────────────
                if scan_status in ("empty", "running", "initializing", "pending"):
                    print(f"  [~] Skipping '{scan_name}'  (status: {scan_status})")
                    stats["skipped"] += 1
                    export_log.append({
                        "folder": folder_name, "scan": scan_name,
                        "status": "skipped", "reason": scan_status,
                    })
                    continue

                print(f"  [→] '{scan_name}'  (id={scan_id}, status={scan_status})",
                      end="", flush=True)

                try:
                    # 1. Request generation
                    file_id, token = self.request_export(scan_id)

                    # 2. Wait for Nessus to finish generating the file
                    self.wait_until_ready(scan_id, file_id, token, scan_name)

                    # 3. Download
                    content  = self.download(scan_id, file_id)
                    size_kb  = len(content) / 1024

                    # 4. Save
                    out_file.write_bytes(content)

                    print(f"  ✓  {size_kb:.0f} KB  →  {out_file.name}")
                    stats["success"] += 1
                    export_log.append({
                        "folder":   folder_name,
                        "scan":     scan_name,
                        "scan_id":  scan_id,
                        "file":     str(out_file),
                        "size_kb":  round(size_kb, 1),
                        "status":   "success",
                    })

                except Exception as exc:
                    print(f"  ✗  FAILED — {exc}")
                    stats["failed"] += 1
                    export_log.append({
                        "folder":  folder_name,
                        "scan":    scan_name,
                        "scan_id": scan_id,
                        "status":  "failed",
                        "error":   str(exc),
                    })

        # ── write audit log ────────────────────────────────────────────
        log_path = out / "_export_log.json"
        log_path.write_text(json.dumps({
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "nessus_host": self.base_url,
            "stats":       stats,
            "exports":     export_log,
        }, indent=2))

        print(f"\n{'='*62}")
        print(f"  Done!  Total={stats['total']}  "
              f"OK={stats['success']}  "
              f"Skipped={stats['skipped']}  "
              f"Failed={stats['failed']}")
        print(f"  Log → {log_path}")
        print(f"{'='*62}\n")

        return stats


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="Export every Nessus scan as .nessus, organised by folder",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Environment variables (alternative to flags):
  NESSUS_HOST        server IP/hostname  (default: localhost)
  NESSUS_PORT        port                (default: 8834)
  NESSUS_ACCESS_KEY  API access key      (required)
  NESSUS_SECRET_KEY  API secret key      (required)
  NESSUS_OUTPUT      output directory    (default: ./nessus_exports)

Examples:
  python nessus_export.py --host 192.168.10.3 \\
      --access-key AAAA --secret-key BBBB

  python nessus_export.py --host 192.168.10.3 \\
      --access-key AAAA --secret-key BBBB \\
      --output /mnt/backup/nessus --folder "Production"

Get API keys:  Nessus → My Account → API Keys → Generate
        """
    )
    ap.add_argument("--host",       default=os.environ.get("NESSUS_HOST",   "localhost"))
    ap.add_argument("--port",       default=int(os.environ.get("NESSUS_PORT", "8834")), type=int)
    ap.add_argument("--access-key", default=os.environ.get("NESSUS_ACCESS_KEY"))
    ap.add_argument("--secret-key", default=os.environ.get("NESSUS_SECRET_KEY"))
    ap.add_argument("--output",     default=os.environ.get("NESSUS_OUTPUT", "./nessus_exports"))
    ap.add_argument("--folder",     default=None, help="Filter by folder name (partial match)")
    ap.add_argument("--scan",       default=None, help="Filter by scan name (partial match)")
    ap.add_argument("--verify-ssl", action="store_true",
                    help="Enable SSL cert verification (off by default for self-signed certs)")

    args = ap.parse_args()

    if not args.access_key or not args.secret_key:
        ap.error(
            "API keys are required.\n"
            "Pass --access-key and --secret-key, or set "
            "NESSUS_ACCESS_KEY / NESSUS_SECRET_KEY environment variables.\n"
            "Generate them in Nessus: My Account → API Keys → Generate"
        )

    exporter = NessusExporter(
        host=args.host, port=args.port,
        access_key=args.access_key, secret_key=args.secret_key,
        verify_ssl=args.verify_ssl,
    )

    stats = exporter.export_all(
        output_dir=args.output,
        folder_filter=args.folder,
        scan_filter=args.scan,
    )

    sys.exit(0 if stats["failed"] == 0 else 1)


if __name__ == "__main__":
    main()