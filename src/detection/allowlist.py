"""Load the approved-source allowlist and answer lookups for the rule engine."""
import os
import yaml


class Allowlist:
    def __init__(self, path):
        self.path = path
        self._mtime = None
        self.roles = {}
        self.by_identity = {}  # (sysid, compid) -> list of approved entries
        self.reload_if_changed()

    def reload_if_changed(self):
        """Re-read the file only when it has been modified."""
        mtime = os.path.getmtime(self.path)
        if mtime == self._mtime:
            return False
        with open(self.path) as f:
            data = yaml.safe_load(f) or {}
        by_identity = {}
        for entry in data.get("vehicles", []):
            entry["role"] = "vehicle"
            by_identity.setdefault((entry["sysid"], entry["compid"]), []).append(entry)
        for entry in data.get("sources", []):
            by_identity.setdefault((entry["sysid"], entry["compid"]), []).append(entry)
        self.roles = data.get("roles", {})
        self.by_identity = by_identity
        self._mtime = mtime
        return True

    def match(self, sysid, compid, ip, port):
        """Return (status, entry): ok, unknown_identity or wrong_endpoint."""
        entries = self.by_identity.get((sysid, compid))
        if not entries:
            return "unknown_identity", None
        for entry in entries:
            if entry.get("ip") == ip and entry.get("port") in (None, port):
                return "ok", entry
        return "wrong_endpoint", entries[0]

    def is_allowed(self, entry, msg_type):
        """Check the role-based permission of an approved source."""
        if entry.get("role") == "vehicle":
            return True
        allowed = self.roles.get(entry.get("role"), {}).get("allowed_messages", [])
        return "*" in allowed or msg_type in allowed


if __name__ == "__main__":
    al = Allowlist("config/allowlist.yaml")
    print("real QGC      :", al.match(255, 190, "172.20.144.1", 18570)[0])
    print("foreign sysid :", al.match(42, 190, "172.20.144.1", 18570)[0])
    print("spoofed QGC   :", al.match(255, 190, "172.20.148.93", 40000)[0])
