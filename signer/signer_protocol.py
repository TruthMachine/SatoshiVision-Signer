
import json

from electrumsv.constants import ScriptType
from electrumsv.transaction import Transaction, XPublicKey


def create_signing_request(transaction_data, prev_txs=None):
    """
    Create the serialized signing request sent to the offline signer.
    """

    request = {
        "protocol": "electrumsvp-signer",
        "version": 1,
        "transaction": dict(transaction_data),
    }

    if prev_txs:
        request["transaction"]["prev_txs"] = [
            prev_tx.to_hex()
            for prev_tx in prev_txs
        ]

    return json.dumps(
        request,
        sort_keys=True,
        separators=(",", ":"),
    )


def apply_signing_response(signing_request, signing_response):
    """
    Apply a serialized signer response to the transaction.

    When previous transactions are supplied, returned public keys
    are checked against the actual previous P2PKH outputs.

    When previous transactions are absent, signatures are still
    cryptographically checked by Transaction.update_signatures(),
    but UTXO ownership and amounts remain unverified.
    """

    request = json.loads(signing_request)
    response = json.loads(signing_response)

    if response.get("protocol") != request.get("protocol"):
        raise ValueError("Protocol mismatch")

    if response.get("version") != request.get("version"):
        raise ValueError("Protocol version mismatch")

    signatures_hex = response.get("signatures")

    if signatures_hex is None:
        raise ValueError("Signing response contains no signatures")

    transaction_data = request["transaction"]
    tx = Transaction.from_dict(transaction_data)

    if len(signatures_hex) != len(tx.inputs):
        raise ValueError(
            "Signing response contains an incorrect number of signatures"
        )

    public_keys_hex = response.get("public_keys")
    public_key_input_indices = []

    if public_keys_hex is not None:
        if len(public_keys_hex) != len(tx.inputs):
            raise ValueError(
                "Signing response contains an incorrect number of public keys"
            )

        prev_txs = getattr(tx.context, "prev_txs", {}) or {}

        for input_index, (txin, public_key_hex) in enumerate(
            zip(tx.inputs, public_keys_hex)
        ):
            if public_key_hex is None:
                continue

            if txin.x_pubkeys:
                raise ValueError(
                    f"Input {input_index} already contains public keys"
                )

            if ScriptType(txin.script_type) != ScriptType.P2PKH:
                raise ValueError(
                    f"Input {input_index} is not a P2PKH input"
                )

            if txin.threshold != 1 or len(txin.signatures) != 1:
                raise ValueError(
                    f"Input {input_index} has an unsupported signature layout"
                )

            if txin.signatures[0] != b"\xff":
                raise ValueError(
                    f"Input {input_index} already contains a signature"
                )

            if txin.value is None:
                raise ValueError(
                    f"Input {input_index} has no supplied amount"
                )

            try:
                public_key_bytes = bytes.fromhex(public_key_hex)
                x_pubkey = XPublicKey(
                    pubkey_bytes=public_key_bytes
                )
                expected_script = (
                    x_pubkey.to_public_key().P2PKH_script().to_bytes()
                )
            except Exception as e:
                raise ValueError(
                    f"Invalid public key for input {input_index}: {e}"
                ) from e

            prev_tx = prev_txs.get(txin.prev_hash)

            if prev_tx is not None:

                if prev_tx.hash() != txin.prev_hash:
                    raise ValueError(
                        f"Previous transaction hash mismatch for input {input_index}"
                    )

                if not 0 <= txin.prev_idx < len(prev_tx.outputs):
                    raise ValueError(
                        f"Previous output index is invalid for input {input_index}"
                    )

                prev_output = prev_tx.outputs[txin.prev_idx]

                if txin.value != prev_output.value:
                    raise ValueError(
                        f"Previous output value mismatch for input {input_index}"
                    )

                actual_script = prev_output.script_pubkey.to_bytes()

                if actual_script != expected_script:
                    raise ValueError(
                        f"Public key does not match previous output for input {input_index}"
                    )

            # If the previous transaction is missing, attach the
            # returned public key and let update_signatures()
            # verify the actual cryptographic signature.
            txin.x_pubkeys = [x_pubkey]
            public_key_input_indices.append(input_index)

    signatures = [
        bytes.fromhex(signature)
        for signature in signatures_hex
    ]

    tx.update_signatures(signatures)

    # update_signatures() recovers the signing public key from
    # each DER signature and only installs matching signatures.
    for input_index in public_key_input_indices:
        if tx.inputs[input_index].signatures[0] == b"\xff":
            raise ValueError(
                f"Signature verification failed for input {input_index}"
            )

    return tx