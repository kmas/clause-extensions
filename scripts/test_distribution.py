"""Test publication without a token, production signing keys or network access."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from securesystemslib.signer import CryptoSigner
from tuf.api.exceptions import LengthOrHashMismatchError, UnsignedMetadataError
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp

import publish
import refresh


REPO = "https://github.com/kmas/clause-extensions/releases/download/"


class Distribution(TestCase):
    ident = "hyprland"
    platform = "x86_64-unknown-linux-gnu"

    def setUp(self):
        self.tag = f"{self.ident}-v0.1.0"
        self.name = f"{self.ident}-0.1.0-{self.platform}.tar.gz"
        self.path = f"{self.tag}/{self.name}"
        self.url = REPO + self.path
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        expires = datetime.now(timezone.utc) + timedelta(days=90)
        root = Metadata(Root(expires=expires))
        keys = {role: CryptoSigner.generate_ed25519() for role in root.signed.roles}
        keys["targets"] = CryptoSigner.generate_ecdsa()
        for role, key in keys.items():
            root.signed.add_key(key.public_key, role)
        self.env = {role.upper() + "_KEY": keys[role].private_bytes.decode()
                    for role in ("snapshot", "timestamp")}

        def write(name, doc):
            doc.sign(keys[doc.signed.type])
            raw = doc.to_bytes()
            (self.folder / name).write_bytes(raw)
            return MetaFile.from_data(1, raw, ["sha256"])

        ref = write("1.root.json", root)
        self.enterContext(mock.patch.object(refresh, "ROOT_SHA256", ref.hashes["sha256"]))
        targets = write("1.targets.json", Metadata(Targets(expires=expires)))
        snapshot = write("1.snapshot.json", Metadata(Snapshot(
            expires=expires, meta={"targets.json": targets})))
        write("timestamp.json", Metadata(Timestamp(expires=expires, snapshot_meta=snapshot)))

        self.asset = b"test package"
        target = TargetFile.from_data(self.path, self.asset, ["sha256"])
        target.unrecognized_fields["custom"] = {
            "id": self.ident, "version": "0.1.0", "target": self.platform,
            "activation": {}, "reach": {},
        }
        self.doc = Metadata(Targets(2, expires=expires, targets={self.path: target}))
        self.key = keys["targets"]
        self.doc.sign(self.key)
        self.output = self.enterContext(mock.patch.object(publish.subprocess, "check_output"))
        self.run = self.enterContext(mock.patch.object(publish.subprocess, "run"))

    def status(self, draft=False):
        return json.dumps(dict(tagName=self.tag, isDraft=draft,
                               isImmutable=not draft, assets=[dict(name=self.name)]))

    def test_invalid_signature_stops_before_github(self):
        self.doc.signed.version += 1
        with self.assertRaises(UnsignedMetadataError):
            publish.stage(self.folder, self.doc.to_bytes())
        self.output.assert_not_called()
        self.run.assert_not_called()

    def test_bad_draft_stays_private(self):
        def download(cmd, check):
            self.assertEqual(cmd[:3], ["gh", "release", "download"])
            (Path(cmd[-1]) / self.name).write_bytes(b"incorrect")
        self.run.side_effect = download
        self.output.return_value = self.status(draft=True)
        with self.assertRaises(LengthOrHashMismatchError):
            publish.stage(self.folder, self.doc.to_bytes())
        self.run.assert_called_once()

    def test_bad_public_asset_then_retry_and_renew(self):
        self.output.side_effect = [self.status(), b"incorrect", self.status(), self.asset]
        with self.assertRaises(LengthOrHashMismatchError):
            publish.stage(self.folder, self.doc.to_bytes())
        self.assertFalse((self.folder / "2.targets.json").exists())
        publish.stage(self.folder, self.doc.to_bytes())
        self.assertEqual(self.output.call_args.args[0][-1], self.url)
        self.run.assert_not_called()
        refresh.refresh(self.folder, self.env, advance=True)
        refresh.refresh(self.folder, self.env)
        _, snapshot, stamp, _ = refresh.load(self.folder)
        self.assertEqual(stamp.signed.version, 3)
        self.assertEqual(snapshot.signed.meta["targets.json"].version, 2)
        with self.assertRaisesRegex(ValueError, "next targets version"):
            publish.stage(self.folder, self.doc.to_bytes())

    def test_next_release_preserves_all_entries(self):
        self.output.side_effect = [self.status(), self.asset]
        publish.stage(self.folder, self.doc.to_bytes())
        refresh.refresh(self.folder, self.env, advance=True)
        self.output.reset_mock()
        role = self.doc.signed
        role.version += 1
        tag = "brew-v0.1.0"
        name = self.name.replace(self.ident, "brew")
        path = f"{tag}/{name}"
        target = TargetFile.from_data(path, self.asset, ["sha256"])
        target.unrecognized_fields["custom"] = dict(role.targets[self.path].custom, id="brew")
        role.targets[path] = target

        def reject():
            self.doc.sign(self.key)
            with self.assertRaises(ValueError):
                publish.stage(self.folder, self.doc.to_bytes())
            self.output.assert_not_called()

        prior = role.targets.pop(self.path)
        reject()
        role.targets[self.path] = prior
        prior.length += 1
        reject()
        prior.length -= 1
        role.targets["extra"] = target
        reject()
        del role.targets["extra"]
        target.custom["id"] = "../brew"
        reject()
        target.custom["id"] = "brew"
        del target.custom["reach"]
        reject()
        target.custom["reach"] = {}
        other = ({"any", "x86_64-unknown-linux-gnu"} - {self.platform}).pop()
        for platform in (other, "aarch64-unknown-linux-gnu"):
            target.custom["target"] = platform
            reject()
        # Named for its target, and still not one the catalog takes.
        unknown = path.replace(self.platform, platform)
        role.targets[unknown] = role.targets.pop(path)
        reject()
        role.targets[path] = role.targets.pop(unknown)
        target.custom["target"] = self.platform
        role.version += 1
        reject()
        role.version -= 1
        self.doc.sign(self.key)
        self.output.side_effect = [self.status().replace(self.ident, "brew"), self.asset]
        publish.stage(self.folder, self.doc.to_bytes())
        self.assertTrue(self.output.call_args.args[0][-1].endswith("/" + path))
        refresh.refresh(self.folder, self.env, advance=True)
        _, _, _, current = refresh.load(self.folder)
        self.assertEqual(current.signed.targets, role.targets)

    def test_the_other_target_is_a_version_of_its_own(self):
        self.output.side_effect = [self.status(), self.asset]
        publish.stage(self.folder, self.doc.to_bytes())
        refresh.refresh(self.folder, self.env, advance=True)
        self.output.reset_mock()
        role = self.doc.signed
        other = ({"any", "x86_64-unknown-linux-gnu"} - {self.platform}).pop()

        def add(version):
            role.version = 3
            path = f"{self.ident}-v{version}/{self.ident}-{version}-{other}.tar.gz"
            target = TargetFile.from_data(path, self.asset, ["sha256"])
            target.unrecognized_fields["custom"] = dict(
                role.targets[self.path].custom, version=version, target=other)
            role.targets[path] = target
            self.doc.sign(self.key)
            return path

        path = add("0.1.0")
        with self.assertRaisesRegex(ValueError, "already published"):
            publish.stage(self.folder, self.doc.to_bytes())
        self.output.assert_not_called()
        del role.targets[path]
        path = add("0.2.0")
        status = dict(tagName=path.split("/")[0], isDraft=False, isImmutable=True,
                      assets=[dict(name=path.split("/")[1])])
        self.output.side_effect = [json.dumps(status), self.asset]
        publish.stage(self.folder, self.doc.to_bytes())
        refresh.refresh(self.folder, self.env, advance=True)
        _, _, _, current = refresh.load(self.folder)
        self.assertEqual(set(current.signed.targets), {self.path, path})

    def test_unexpected_assets_block_publication(self):
        status = json.loads(self.status(draft=True))
        status["assets"].append(dict(name="extra"))
        self.output.return_value = json.dumps(status)
        with self.assertRaisesRegex(ValueError, "unexpected assets"):
            publish.stage(self.folder, self.doc.to_bytes())
        self.run.assert_not_called()


class Portable(Distribution):
    """The same, with a package for any architecture."""

    ident = "example-script"
    platform = "any"
