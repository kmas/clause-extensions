"""Verify the hardware-approved release before advancing the catalog."""
import json
import os
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path

from refresh import FOLDER, approved, load, require


def release(target):
    tag, name = target.path.split("/")
    url = "https://github.com/kmas/clause-extensions/releases/download/" + target.path

    def status():
        info = json.loads(subprocess.check_output([
            "gh", "release", "view", tag, "--json", "tagName,isDraft,isImmutable,assets"]))
        require(info["tagName"] == tag and [a["name"] for a in info["assets"]] == [name],
                "Wrong release or unexpected assets")
        return info

    info = status()
    if info["isDraft"]:
        with TemporaryDirectory() as work:
            subprocess.run(["gh", "release", "download", tag, "--pattern", name, "--dir", work],
                           check=True)
            target.verify_length_and_hashes((Path(work) / name).read_bytes())
        subprocess.run(["gh", "release", "edit", tag, "--draft=false"], check=True)
        info = status()
    require(not info["isDraft"] and info["isImmutable"], "Expected immutable release")
    public = subprocess.check_output([
        "curl", "-q", "--proto", "=https", "--fail", "--location", "--retry", "4",
        "--max-time", "90", "--max-filesize", str(target.length), url])
    target.verify_length_and_hashes(public)


def stage(folder, data):
    root, _, _, current = load(folder)
    target = approved(root, current, data)
    release(target)
    with (folder / f"{current.signed.version + 1}.targets.json").open("xb") as output:
        output.write(data)


if __name__ == "__main__":
    stage(FOLDER, os.environ["SIGNED_TARGETS"].encode())
