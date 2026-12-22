"""Local regtest settings. The runner must pin the node build independently."""

import os

TARGET = os.environ.get("HDK_TARGET", "hashstone")
if TARGET not in ("hashstone", "shrincsnet"):
    raise ValueError("HDK_TARGET must be hashstone or shrincsnet")
LEGACY = TARGET == "shrincsnet"
PROFILES = ("typed", "hash-cover") if LEGACY else ("hash-cover",)
CLI_PROFILES = tuple(p.replace("-", "") for p in PROFILES)


def activation_args():
    args = ["-testactivationheight=p2mr@1"]
    if LEGACY:
        args.append("-testactivationheight=hashcover@1")
    return args


def check_node(node):
    """Check the local chain and activation after the first block was mined."""
    if node.getblockchaininfo()["chain"] != "regtest":
        raise RuntimeError("regtest required")
    deployments = node.getdeploymentinfo()["deployments"]
    if not deployments.get("p2mr", {}).get("active"):
        raise RuntimeError("inactive P2MR deployment")
    if LEGACY:
        if not deployments.get("hashcover", {}).get("active"):
            raise RuntimeError("SHRINCSnet requires active hashcover")
    elif "hashcover" in deployments:
        raise RuntimeError("separate hashcover deployment, check HDK_TARGET and NODESRC")


if __name__ == "__main__":
    print(*activation_args(), sep="\n")
