"""Verify the published Clause catalog and renew only the two online TUF roles."""
import hashlib
import os
import re
import sys
from copy import deepcopy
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
    return root, snapshot, timestamp, targets


PLATFORMS = {"any", "x86_64-unknown-linux-gnu"}


def approved(root, current, data):
    doc = Metadata.from_bytes(data)
    root.verify_delegate("targets", doc)
    role = doc.signed
    old = current.signed
    require(isinstance(role, Targets) and role.version == old.version + 1
            and not role.is_expired(), "Expected next targets version")
    added = role.targets.keys() - old.targets.keys()
    require(len(added) == 1, "Expected one new package")
    path, = added
    target = role.targets[path]
    expected = deepcopy(old)
    expected.version += 1
    expected.targets[path] = target
    require(Metadata(expected).signed_bytes == doc.signed_bytes, "Changed existing catalog")
    custom = target.custom
    ident, version, platform = custom["id"], custom["version"], custom["target"]
    tag = f"{ident}-v{version}"
    require(all(old_path.split("/")[0] != tag for old_path in old.targets), "Release already published")
    require(re.fullmatch(r"[a-z][a-z0-9_-]*", ident)
            and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", version)
            and platform in PLATFORMS
            and isinstance(custom.get("activation"), dict)
            and isinstance(custom.get("reach"), dict)
            and "withdrawn" not in custom
            and path == f"{tag}/{ident}-{version}-{platform}.tar.gz"
            and 0 < target.length <= 64 << 20
            and set(target.hashes) == {"sha256"}
            and re.fullmatch("[0-9a-f]{64}", target.hashes["sha256"]), "Invalid package")
    return target


def refresh(folder, env, *, advance=False):
    root, old_snapshot, old_timestamp, current = load(folder, renewing=True)

    def signed(role):
        key = load_pem_private_key(env[role.type.upper() + "_KEY"].encode(), password=None)
        doc = Metadata(role)
        doc.sign(CryptoSigner(key))
        root.signed.verify_delegate(role.type, doc.signed_bytes, doc.signatures)
        return doc.to_bytes()

    now = datetime.now(timezone.utc)
    version = old_snapshot.signed.version + 1
    meta = old_snapshot.signed.meta
    if advance:
        next_version = current.signed.version + 1
        data = (folder / f"{next_version}.targets.json").read_bytes()
        approved(root, current, data)
        meta = {"targets.json": MetaFile.from_data(next_version, data, ["sha256"])}
    snapshot = signed(Snapshot(version, expires=now + timedelta(days=7), meta=meta))
    timestamp = signed(Timestamp(old_timestamp.signed.version + 1, expires=now + timedelta(days=2),
                                 snapshot_meta=MetaFile.from_data(version, snapshot, ["sha256"])))
    with (folder / f"{version}.snapshot.json").open("xb") as output:
        output.write(snapshot)
    (folder / "timestamp.json").write_bytes(timestamp)
    load(folder)


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify"]:
        load(FOLDER)
    elif sys.argv[1:] == ["--advance"]:
        refresh(FOLDER, os.environ, advance=True)
    elif not sys.argv[1:]:
        refresh(FOLDER, os.environ)
    else:
        sys.exit("usage: refresh.py [--verify|--advance]")
