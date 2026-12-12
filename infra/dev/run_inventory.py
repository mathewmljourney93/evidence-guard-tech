"""Start the inventory API and worker together, against the configured PostgreSQL database."""

import argparse
import os
import subprocess
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="EvidenceGuard inventory workspace")
    parser.add_argument(
        "--init", action="store_true", help="Explicitly migrate and seed synthetic data"
    )
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--entra", action="store_true")
    parser.add_argument("--enterprise", action="store_true")
    args = parser.parse_args()
    if args.enterprise:
        os.environ["EG_ENTERPRISE"] = "1"
        os.environ.setdefault("EG_ENTERPRISE_SIGNING_KEY", ".local/enterprise-signing-key.pem")
    if args.init:
        admin_env = dict(os.environ)
        if os.environ.get("EG_DATABASE_ADMIN_URL"):
            admin_env["EG_DATABASE_URL"] = os.environ["EG_DATABASE_ADMIN_URL"]
        subprocess.run(
            [
                sys.executable,
                "-m",
                "evidenceguard_api.inventory_app",
                "init",
                *(["--enterprise"] if args.enterprise else []),
            ],
            env=admin_env,
            check=True,
        )
    if args.enterprise and args.init:
        subprocess.run(
            [sys.executable, "-m", "evidenceguard_api.enterprise_admin", "keygen"], check=True
        )
    worker = subprocess.Popen([sys.executable, "-m", "evidenceguard_worker.inventory_run"])
    try:
        command = [
            sys.executable,
            "-m",
            "evidenceguard_api.inventory_app",
            "serve",
            "--port",
            str(args.port),
        ]
        command.append("--entra" if args.entra else "--demo")
        if args.enterprise:
            command.append("--enterprise")
        subprocess.run(command, check=True)
    finally:
        worker.terminate()
        try:
            worker.wait(timeout=15)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()


if __name__ == "__main__":
    main()
