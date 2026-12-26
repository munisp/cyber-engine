"""Isolated drill child. Exit after acceptance, before saving a local acknowledgement."""
import json
import os
from pathlib import Path
import ssl
import sys

import httpx

from cyberengine import financial as fs
from cyberengine.relay import response_data
from scripts.financial_exchange import assemble


def run(job):
    root = Path(job["root"])
    tenant = job["tenant"]
    port = int(job["port"])
    if os.geteuid() == 0 or tenant not in ("harbor", "summit") or not 1024 <= port <= 65535:
        raise ValueError("invalid isolated drill")
    paths = {name: root/(tenant+"-"+name+".json") for name in fs.SOURCES}
    context = ssl.create_default_context(cafile=str(root/"engine"/"tls.pem"))
    with httpx.Client(base_url=f"https://127.0.0.1:{port}", verify=context,
                      timeout=5, trust_env=False, follow_redirects=False) as client:
        def authorize():
            response = client.get(f"/v1/{tenant}/fs-status",
                                  headers={"Authorization": "Bearer "+job["reader"]})
            return response_data(response, tenant)[0]

        packet = assemble(paths, tenant, job["enrollment"],
                          fs.FinancialPlan.model_validate(job["settings"]), authorize, pin=job["pin"])
        response = client.post(f"/v1/{tenant}/fs-batch", json=packet,
                               headers={"Authorization": "Bearer "+job["sender"]})
        result, _ = response_data(response, tenant)
        if result["duplicate"] is False and result["receipt"]:
            os._exit(74)
        raise RuntimeError("expected first acceptance")


if __name__ == "__main__":
    os.umask(0o077)
    run(json.load(sys.stdin))
