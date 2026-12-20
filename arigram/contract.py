"""Generate the client API contract without enabling public interactive docs."""
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch


def schema(app):
    import copy
    api = copy.deepcopy(app.openapi())
    use = ["/v1/native/", "/v1/login/", "/v1/subscription", "/v1/themes/", "/v1/cloud/settings",
           "/v1/support/tickets", "/v1/privacy/", "/v1/vpn/catalog", "/v1/logout"]
    api["paths"] = {p: methods for p, methods in api["paths"].items() if any(p.startswith(prefix) for prefix in use)}
    used = set()
    def visit(value):
        if isinstance(value, dict):
            if "$ref" in value:
                name = value["$ref"].split("/")[-1]
                if name not in used:
                    used.add(name)
                    visit(api["components"]["schemas"][name])
            for v in value.values():
                visit(v)
        elif isinstance(value, list):
            for v in value:
                visit(v)
    visit(api["paths"])
    api["components"]["schemas"] = {k:v for k,v in api["components"]["schemas"].items() if k in used}
    api["components"]["securitySchemes"] = {
        "BrowserSession": {"type": "apiKey", "in":"cookie", "name":"__Host-ari_session"},
        "MessengerAccess": {"type":"http", "scheme":"bearer", "bearerFormat":"opaque"}
    }
    for path, methods in api["paths"].items():
        for method, operation in methods.items():
            public = path.startswith("/v1/login/") or (path == "/v1/native/links" and method == "post")
            if path == "/v1/vpn/catalog":
                operation["security"] = [{}, {"BrowserSession":[]}]
            elif not public:
                operation["security"] = [{"MessengerAccess" if path == "/v1/native/account" else "BrowserSession":[]}]
                operation["responses"].setdefault("401", {"description":"Expired or missing authorization"})
            if path.startswith("/v1/native/"):
                operation["responses"].setdefault("403", {"description":"Unexpected browser origin"})
                if "422" in operation["responses"]:
                    operation["responses"]["422"] = {"description":"Invalid device request"}
    return api


def main():
    from arigram.main import create_app
    with tempfile.TemporaryDirectory() as work:
        with patch.dict(os.environ, {"ARIGRAM_DB":str(Path(work)/"contract.sqlite")}, clear=True):
            api = schema(create_app())
    print(json.dumps(api, indent=2, sort_keys=True, ensure_ascii=False))


if __name__ == "__main__":
    main()
