#!/usr/bin/env python3
"""
00_collect_environment_manifest.py
Recopila metadatos reales verificables del hardware cliente, herramientas y commits exactos
de Chaska, Killa y chaska-webapp para poblar datasets/environment_manifest.json.
"""

import argparse
import datetime
import json
import os
import platform
import subprocess
from pathlib import Path


def run_cmd(cmd: list[str]) -> str:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=10)
        return out.strip()
    except Exception:
        return ""


def get_ram_gb() -> int:
    if platform.system() == "Windows":
        out = run_cmd([
            "powershell",
            "-NoProfile",
            "-Command",
            "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)",
        ])
        if out.isdigit():
            return int(out)
    return 0


def get_cpu_name() -> str:
    if platform.system() == "Windows":
        out = run_cmd([
            "powershell",
            "-NoProfile",
            "-Command",
            "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name).Trim()",
        ])
        if out:
            return out
    return platform.processor()


def main() -> None:
    base_dir = Path(__file__).resolve().parents[1]
    template_path = base_dir / "templates_csv" / "environment_manifest.template.json"
    default_out = base_dir / "datasets" / "environment_manifest.json"

    parser = argparse.ArgumentParser(description="Genera environment_manifest.json con datos reales de la estación.")
    parser.add_argument("--chaska-dir", default=r"c:\Users\ASUS\dev\Chaska")
    parser.add_argument("--killa-dir", default=r"c:\Users\ASUS\dev\Killa")
    parser.add_argument("--webapp-dir", default=r"c:\Users\ASUS\dev\chaska-webapp")
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args()

    manifest = json.loads(template_path.read_text(encoding="utf-8"))
    manifest["experiment_date_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest["repositories"] = {
        "chaska_backend_branch": run_cmd(["git", "-C", args.chaska_dir, "branch", "--show-current"]),
        "chaska_backend_commit": run_cmd(["git", "-C", args.chaska_dir, "rev-parse", "--short", "HEAD"]),
        "killa_branch": run_cmd(["git", "-C", args.killa_dir, "branch", "--show-current"]),
        "killa_tag": run_cmd(["git", "-C", args.killa_dir, "describe", "--tags", "--always"]),
        "chaska_webapp_branch": run_cmd(["git", "-C", args.webapp_dir, "branch", "--show-current"]),
        "chaska_webapp_commit": run_cmd(["git", "-C", args.webapp_dir, "rev-parse", "--short", "HEAD"]),
    }

    java_ver = run_cmd(["java", "-version"]).splitlines()
    manifest["client_station"]["os"] = f"{platform.system()} {platform.release()} ({platform.version()})"
    manifest["client_station"]["cpu"] = get_cpu_name()
    manifest["client_station"]["ram_gb"] = get_ram_gb()
    manifest["client_station"]["java_version"] = java_ver[0] if java_ver else ""
    manifest["client_station"]["python_version"] = platform.python_version()

    docker_ver = run_cmd(["docker", "--version"])
    if docker_ver:
        manifest["client_station"]["docker_cli"] = docker_ver

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[OK] Manifiesto generado en: {out_path}")
    print("     Completa manualmente pcsc_reader_model, pkcs11_middleware, browser_and_version y server_vps.")


if __name__ == "__main__":
    main()
