"""Refresh the offline suggestion catalog. Review the pinned revision and diff before shipping."""
from pathlib import Path
import json
from urllib.request import urlopen
from urllib.parse import urlsplit

revision = "c82a0d0e1cc137568ba49e79a214a936c3d5bcb3"
base = f"https://raw.githubusercontent.com/apple/password-manager-resources/{revision}/"
root = Path(__file__).parent


def fetch(path):
    with urlopen(base + path, timeout=15) as response:
        return response.read()


groups = json.loads(fetch("quirks/shared-credentials.json"))
urls = json.loads(fetch("quirks/change-password-URLs.json"))
# Never merge groups or use historical redirects. For larger groups, require
# a unique peer with the same HTTPS account management URL.
partners = {}
for group in groups:
    domains = group.get("shared", [])
    for host in domains:
        for peer in domains:
            if peer == host:
                continue
            if len(domains) == 2 or (
                urlsplit(urls.get(host, "")).scheme == "https"
                and urls.get(peer) == urls[host]
            ):
                partners.setdefault(host, set()).add(peer)
pairs = {host: next(iter(peers)) for host, peers in partners.items() if len(peers) == 1}
data = {"license": fetch("LICENSE.md").decode(), "revision": revision, "partners": pairs}
(root / "partners.json").write_bytes((json.dumps(data, indent=2, sort_keys=True) + "\n").encode())
print(f"Generated {len(pairs)} directional suggestions")
