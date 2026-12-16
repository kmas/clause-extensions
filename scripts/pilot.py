"""Verify the hardware-approved Hyprland pilot before advancing the catalog."""
import json
import os
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

from refresh import FOLDER, NAME, TAG, URL, approved, load, require


def release(target):
    def status():
        info = json.loads(subprocess.check_output([
            "gh", "release", "view", TAG, "--json", "tagName,isDraft,isImmutable,assets"]))
        require(info["tagName"] == TAG and [a["name"] for a in info["assets"]] == [NAME],
                "Wrong release or unexpected assets")
        return info

    info = status()
    if info["isDraft"]:
        with TemporaryDirectory() as work:
            subprocess.run(["gh", "release", "download", TAG, "--pattern", NAME, "--dir", work],
                           check=True)
            target.verify_length_and_hashes((Path(work) / NAME).read_bytes())
        subprocess.run(["gh", "release", "edit", TAG, "--draft=false"], check=True)
        info = status()
    require(not info["isDraft"] and info["isImmutable"], "Expected immutable release")
    public = subprocess.check_output([
        "curl", "-q", "--proto", "=https", "--fail", "--location", "--retry", "4",
        "--max-time", "90", "--max-filesize", str(target.length), URL])
    target.verify_length_and_hashes(public)


def stage(folder, data):
    root, snapshot, _ = load(folder)
    target = approved(root, snapshot, data)
    release(target)
    with (folder / "2.targets.json").open("xb") as output:
        output.write(data)


if __name__ == "__main__":
    stage(FOLDER, os.environ["PILOT"].encode())
