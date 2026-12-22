import hashlib as hashes


def fingerprint(payload: memoryview) -> str:
    return hashes.sha256(payload.obj).hexdigest()
