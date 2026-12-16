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


TAG = "hyprland-v0.1.0"
NAME = "hyprland-0.1.0-x86_64-unknown-linux-gnu.tar.gz"
PATH = f"{TAG}/{NAME}"
URL = "https://github.com/kmas/clause-extensions/releases/download/" + PATH


class Distribution(TestCase):
    def setUp(self):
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
        target = TargetFile.from_data(PATH, self.asset, ["sha256"])
        target.unrecognized_fields["custom"] = {
            "id": "hyprland", "version": "0.1.0", "target": "x86_64-unknown-linux-gnu",
            "activation": {}, "reach": {},
        }
        self.doc = Metadata(Targets(2, expires=expires, targets={PATH: target}))
        self.key = keys["targets"]
        self.doc.sign(self.key)
        self.output = self.enterContext(mock.patch.object(publish.subprocess, "check_output"))
        self.run = self.enterContext(mock.patch.object(publish.subprocess, "run"))

    def status(self, draft=False):
        return json.dumps(dict(tagName=TAG, isDraft=draft,
                               isImmutable=not draft, assets=[dict(name=NAME)]))

    def test_invalid_signature_stops_before_github(self):
        self.doc.signed.version += 1
        with self.assertRaises(UnsignedMetadataError):
            publish.stage(self.folder, self.doc.to_bytes())
        self.output.assert_not_called()
        self.run.assert_not_called()

    def test_bad_draft_stays_private(self):
        def download(cmd, check):
            self.assertEqual(cmd[:3], ["gh", "release", "download"])
            (Path(cmd[-1]) / NAME).write_bytes(b"incorrect")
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
        self.assertEqual(self.output.call_args.args[0][-1], URL)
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
        name = NAME.replace("hyprland", "brew")
        path = f"{tag}/{name}"
        target = TargetFile.from_data(path, self.asset, ["sha256"])
        target.unrecognized_fields["custom"] = dict(role.targets[PATH].custom, id="brew")
        role.targets[path] = target

        def reject():
            self.doc.sign(self.key)
            with self.assertRaises(ValueError):
                publish.stage(self.folder, self.doc.to_bytes())
            self.output.assert_not_called()

        prior = role.targets.pop(PATH)
        reject()
        role.targets[PATH] = prior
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
        role.version += 1
        reject()
        role.version -= 1
        self.doc.sign(self.key)
        self.output.side_effect = [self.status().replace("hyprland", "brew"), self.asset]
        publish.stage(self.folder, self.doc.to_bytes())
        self.assertTrue(self.output.call_args.args[0][-1].endswith("/" + path))
        refresh.refresh(self.folder, self.env, advance=True)
        _, _, _, current = refresh.load(self.folder)
        self.assertEqual(current.signed.targets, role.targets)

    def test_unexpected_assets_block_publication(self):
        status = json.loads(self.status(draft=True))
        status["assets"].append(dict(name="extra"))
        self.output.return_value = json.dumps(status)
        with self.assertRaisesRegex(ValueError, "unexpected assets"):
            publish.stage(self.folder, self.doc.to_bytes())
        self.run.assert_not_called()
