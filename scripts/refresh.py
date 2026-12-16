"""Verify the published Clause catalog and renew only the two online TUF roles."""
import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, Targets, Timestamp

ROOT_SHA256 = "3e95d0d013b12fb7be85df255a5aa3bc573eebe6acb4dab4a3b57c331e8d6353"
FOLDER = Path(__file__).resolve().parents[1] / "metadata"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(folder, *, renewing=False):
    raw = (folder / "1.root.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == ROOT_SHA256, "Unexpected root")
    root = Metadata.from_bytes(raw)
    require(isinstance(root.signed, Root) and root.signed.version == 1, "Expected root 1")

    def verify(doc, kind):
        require(isinstance(doc.signed, kind), "Unexpected role")
        role = doc.signed.type
        root.signed.verify_delegate(role, doc.signed_bytes, doc.signatures)
        if kind in (Root, Targets) or not renewing:
            require(not doc.signed.is_expired(), f"Expired {role} metadata")
        if kind in (Root, Targets) and doc.signed.is_expired(datetime.now(timezone.utc) + timedelta(days=30)):
            print(f"::warning::{role} needs manual renewal within 30 days")

    def linked(ref, kind):
        data = (folder / f"{ref.version}.{kind.type}.json").read_bytes()
        require(ref.length and ref.hashes and "sha256" in ref.hashes, "Missing length or SHA-256")
        ref.verify_length_and_hashes(data)
        doc = Metadata.from_bytes(data)
        verify(doc, kind)
        require(doc.signed.version == ref.version, "Version mismatch")
        return doc

    verify(root, Root)
    timestamp = Metadata.from_file(str(folder / "timestamp.json"))
    verify(timestamp, Timestamp)
    snapshot = linked(timestamp.signed.snapshot_meta, Snapshot)
    require(set(snapshot.signed.meta) == {"targets.json"}, "Unexpected snapshot entries")
    targets = linked(snapshot.signed.meta["targets.json"], Targets)
    require(targets.signed.delegations is None, "Unexpected delegations")
    return root, snapshot, timestamp


def refresh(folder, env):
    root, old_snapshot, old_timestamp = load(folder, renewing=True)

    def signed(role):
        key = load_pem_private_key(env[role.type.upper() + "_KEY"].encode(), password=None)
        doc = Metadata(role)
        doc.sign(CryptoSigner(key))
        root.signed.verify_delegate(role.type, doc.signed_bytes, doc.signatures)
        return doc.to_bytes()

    now = datetime.now(timezone.utc)
    version = old_snapshot.signed.version + 1
    snapshot = signed(Snapshot(version, expires=now + timedelta(days=7), meta=old_snapshot.signed.meta))
    timestamp = signed(Timestamp(old_timestamp.signed.version + 1, expires=now + timedelta(days=2),
                                 snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"])))
    with (folder / f"{version}.snapshot.json").open("xb") as output:
        output.write(snapshot)
    (folder / "timestamp.json").write_bytes(timestamp)
    load(folder)


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        load(FOLDER)
    elif not sys.argv[1:]:
        refresh(FOLDER, os.environ)
    else:
        sys.exit("usage: refresh.py [--verify]")
