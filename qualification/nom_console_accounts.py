"""Check one pinned console account fixture with the public NoM codec."""

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from offline_session.nom_wire import account_block_hash, decode_call
from offline_session.pr138 import CONTRACT_HEX, CompatibilityError, fixed_hex, payable
from qualification.nom_current_admission import decoded


FIXTURE_COMMIT = "3b6e5601da164c2c8a8274eac1a1a507924e9697"
FIXTURE_SHA256 = "34ecd936d81475acf7c19508ff24f77c944b3984983bfbc3fd73b2474d88aad9"
FIXTURE_BYTES = 115564
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def require(condition, reason):
    if not condition:
        raise CompatibilityError(reason)


def read_fixture(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == FIXTURE_BYTES, "FIXTURE_SIZE_OR_TYPE")
        return stream.read(FIXTURE_BYTES + 1)


def address_bytes(value, hrp, size):
    prefix = hrp + "1"
    require(type(value) is str and value.startswith(prefix)
            and len(value) == len(prefix) + size * 8 // 5 + 6, "BECH32_SHAPE")
    symbols = value[len(prefix):]
    require(all(symbol in BECH32 for symbol in symbols), "BECH32_ALPHABET")
    words = [BECH32.index(symbol) for symbol in symbols]
    state = 1
    for word in [*(ord(char) >> 5 for char in hrp), 0, *(ord(char) & 31 for char in hrp), *words]:
        top = state >> 25
        state = (state & 0x1FFFFFF) << 5 ^ word
        for bit, generator in enumerate(BECH32_GENERATORS):
            if top >> bit & 1:
                state ^= generator
    require(state == 1, "BECH32_CHECKSUM")
    number = 0
    for word in words[:-6]:
        number = (number << 5) | word
    return number.to_bytes(size, "big")


def wire_bytes(value):
    require(type(value) is str, "INVALID_BASE64")
    try:
        raw = base64.b64decode(value, validate=True)
    except binascii.Error:
        raise CompatibilityError("INVALID_BASE64") from None
    require(base64.b64encode(raw).decode("ascii") == value, "INVALID_BASE64")
    return raw


def checked_block(row, kind, descendants=()):
    require(type(row) is dict and row["version"] == 1 and row["chainIdentifier"] == 69
            and row["blockType"] == kind, "ACCOUNT_PROFILE")
    require([child["hash"] for child in row["descendantBlocks"]] == list(descendants), "ACCOUNT_DESCENDANTS")
    ack = row["momentumAcknowledged"]
    fields = {
        "version": str(row["version"]), "chain_id": str(row["chainIdentifier"]),
        "block_type": str(row["blockType"]), "previous_hash_hex": row["previousHash"],
        "height": str(row["height"]), "momentum_hash_hex": ack["hash"],
        "momentum_height": str(ack["height"]), "address_hex": address_bytes(row["address"], "z", 20).hex(),
        "to_address_hex": address_bytes(row["toAddress"], "z", 20).hex(), "amount": row["amount"],
        "token_standard_hex": address_bytes(row["tokenStandard"], "zts", 10).hex(),
        "from_block_hash_hex": row["fromBlockHash"], "descendant_hashes_hex": list(descendants),
        "data_hex": wire_bytes(row["data"]).hex(), "fused_plasma": str(row["fusedPlasma"]),
        "difficulty": str(row["difficulty"]), "nonce_hex": row["nonce"],
    }
    require(account_block_hash(fields) == row["hash"], "ACCOUNT_HASH")
    return fields


def check_signature(row, fields, verify):
    key = wire_bytes(row["publicKey"])
    signature = wire_bytes(row["signature"])
    require(len(key) == 32 and len(signature) == 64, "ACCOUNT_AUTHORIZATION_SIZE")
    signer = b"\0" + hashlib.sha3_256(key).digest()[:19]
    require(signer.hex() == fields["address_hex"], "ACCOUNT_SIGNER")
    require(verify(key, fixed_hex(row["hash"], 32), signature), "ACCOUNT_SIGNATURE")


def openssl_verifier(executable, folder):
    def verify(key, message, signature):
        (folder / "public.der").write_bytes(ED25519_SPKI + key)
        (folder / "message.bin").write_bytes(message)
        (folder / "signature.bin").write_bytes(signature)
        result = subprocess.run(
            [executable, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "public.der",
             "-rawin", "-in", "message.bin", "-sigfile", "signature.bin"],
            cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
        )
        return result.returncode == 0
    return verify


def confirmation(row):
    detail = row["confirmationDetail"]
    return detail["momentumHeight"], fixed_hex(detail["momentumHash"], 32)


def inspect_accounts(raw, verify):
    """Return an address-free report on the exact account fixture."""
    require(len(raw) == FIXTURE_BYTES and hashlib.sha256(raw).hexdigest() == FIXTURE_SHA256,
            "FIXTURE_DIGEST_OR_SIZE")
    rows = decoded(raw, FIXTURE_BYTES)["result"]["list"]
    create, parent = rows[3]["pairedAccountBlock"], rows[5]
    unlock = parent["pairedAccountBlock"]
    child, = parent["descendantBlocks"]
    listed, = (row for row in rows if row["hash"] == child["hash"])
    receipt = listed["pairedAccountBlock"]

    opened = checked_block(create, 2)
    released = checked_block(unlock, 2)
    credited = checked_block(receipt, 3)
    paid = checked_block(child, 4)
    received = checked_block(parent, 5, (child["hash"],))
    require(checked_block(listed, 4) == paid, "PAYOUT_COPY")
    create_call = decode_call(bytes.fromhex(opened["data_hex"]))
    unlock_call = decode_call(bytes.fromhex(released["data_hex"]))
    recipient = create_call.get("destination_hex")
    require(create_call["method"] == "Create" and create_call["point_type"] == 2
            and payable(recipient) and unlock_call["method"] == "Unlock"
            and unlock_call["entry_id_hex"] == create["hash"], "FIXED_CREATE_UNLOCK")
    require(opened["to_address_hex"] == released["to_address_hex"] == CONTRACT_HEX
            and released["amount"] == "0" and released["address_hex"] == recipient, "UNLOCK_DESTINATION")
    require(received["address_hex"] == paid["address_hex"] == CONTRACT_HEX
            and received["from_block_hash_hex"] == unlock["hash"] and received["data_hex"] == "0000000000000001"
            and received["previous_hash_hex"] == child["hash"]
            and int(received["height"]) == int(paid["height"]) + 1, "CONTRACT_PAYOUT_LINK")
    require(paid["to_address_hex"] == credited["address_hex"] == recipient
            and paid["amount"] == opened["amount"] and paid["token_standard_hex"] == opened["token_standard_hex"]
            and credited["from_block_hash_hex"] == child["hash"], "FIXED_RECIPIENT_ASSET")
    require(all(row["publicKey"] is None and row["signature"] is None for row in (parent, child, listed)),
            "CONTRACT_AUTHORIZATION")
    for row, fields in ((create, opened), (unlock, released), (receipt, credited)):
        check_signature(row, fields, verify)

    anchor, unlock_at, paid_at, credit_at = map(confirmation, (create, unlock, parent, receipt))
    acknowledgements = [(record["momentumAcknowledged"]["height"],
                         fixed_hex(record["momentumAcknowledged"]["hash"], 32))
                        for record in (unlock, parent, child, receipt)]
    require(acknowledgements == [anchor, unlock_at, unlock_at, paid_at]
            and confirmation(listed) == paid_at
            and tuple(mark[0] for mark in (anchor, unlock_at, paid_at, credit_at)) == (30, 32, 33, 35),
            "REPORTED_PLACEMENT")
    return {
        "schema": "ptlc-nom-console-recipient-accounts-v1", "fixture_commit": FIXTURE_COMMIT,
        "fixture_sha256": FIXTURE_SHA256, "contract_receive_row": 5, "create_row": 3,
        "account_hashes_verified": 5, "user_signatures_verified": 3, "fixed_recipient_and_asset": "MATCH",
        "reported_momentum_heights": {"anchor": 30, "unlock": 32, "payout": 33, "recipient_receive": 35},
        "signed_momentum_membership": "NOT_PERFORMED", "type_2_witness": "NOT_PERFORMED",
        "independent_assessment": "UNFILLED", "application": "NO-GO", "core": "NO-GO",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--scratch", type=Path, required=True, help="owned directory for ephemeral public verification inputs")
    args = parser.parse_args()
    openssl = shutil.which("openssl")
    if openssl is None:
        parser.exit(1, "OpenSSL Ed25519 verification is required.\n")
    try:
        raw = read_fixture(args.fixture)
        with tempfile.TemporaryDirectory(prefix="ptlc-console-signature-", dir=args.scratch) as folder:
            result = inspect_accounts(raw, openssl_verifier(openssl, Path(folder)))
    except (CompatibilityError, OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, IndexError):
        parser.exit(1, "Could not verify the pinned console account fixture.\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
