import getpass
import json

from electrumsv.transaction import Transaction

from signer.signer_protocol import (
    apply_signing_response,
    create_signing_request,
)

from signer.transaction_signer import (
    sign_imported_address_transaction,
    transaction_fingerprint,
)


UNSIGNED_TX = {
    "version": 1,
    "hex": (
        "0100000001c3848ec3b5f72ee2f7bdd014198e5d0b617991d8d22c834313c668ee"
        "7810fbb20e00000000ffffffff0117400200000000001976a914c84f6d17bd38"
        "fa26d9a3eca3dd543b1e57a1be5188ac64ed0e00"
    ),
    "complete": False,
    "inputs": [
        {
            "script_type": 2,
            "threshold": 1,
            "value": 147499,
            "signatures": ["ff"],
            "x_pubkeys": [],
        }
    ],
}


PREVIOUS_TX_HEX = (
    "010000000177053dde5d042cb7e254b55940f200f9c5f03939089cce9b9047c44a87ea9f43"
    "000000006b483045022100fc10f5542c0180ebde0a45f426df00975d0d41a8d9f58c6a"
    "6617ee5fec978d8d022004811dc462c7b08a26957f59ab49f8ce2dd91cdc5ff6bb017"
    "cbf4f369f602aa9412102b5b6e4f5a904c369e0d951c23498092fa0750d177f3b3e3"
    "e05be81b316dc7e2bffffffff0f81c80000000000001976a9143abb047ad894c68d007"
    "f30d8322e23e6a100c67188ac01d90000000000001976a91400c3cfbf82ec00022987"
    "970b0d73c944c3252cc188ac53e20000000000001976a914cf1557ce25b39f9db010"
    "016148ec29cd113bea5e88acf3f30000000000001976a9143ad7389fa80a4a012613"
    "604ea1a2eb11dd427c7f88ac230e0100000000001976a914d4fb7d9cfae3d1735ef"
    "dd579b5c4ad843c0558ad88acf72e0100000000001976a91458411b9ba6c4cf439"
    "ebd978086900df9d8486ad888ac213d0100000000001976a914a761d2023a2825"
    "e56a3590ea954ac4877606cc5488ac5da00100000000001976a9148b055b0de967"
    "b124af7c764a26c994fa7bd2e84588ac54b70100000000001976a914f9ba23a271"
    "2df47907076c74f94f3499d70d744888ac61e20100000000001976a914b05b280f"
    "e066fe56b7c978b2fbc51c37822c06ce88acf7e40100000000001976a9147742c985"
    "be149450e414cf6eb750cfa3daeb4d0388ac68100200000000001976a914c000f7ed"
    "c69163d644a2ea9da14f87c7c75aadcc88accf250200000000001976a9147478fa"
    "956c336d669dbb1806b99bfa4d4807514788ac243e0200000000001976a91456a8"
    "f9bd92f00a12d783e82ec38d71deb87ced2d88ac2b400200000000001976a9140c"
    "5b023328c01dfb168fa652051842e95f867dce88ac55ed0e00"
)


def main():
    print("Imported-address offline signing protocol test")
    print("==============================================")
    print()

    previous_tx = Transaction.from_hex(PREVIOUS_TX_HEX)

    # ONLINE: create request with the previous transaction.
    signing_request = create_signing_request(
        UNSIGNED_TX,
        prev_txs=[previous_tx],
    )

    request_data = json.loads(signing_request)
    tx_data = request_data["transaction"]

    assert "prev_txs" in tx_data
    assert len(tx_data["prev_txs"]) == 1

    print("PASS: Previous transaction included in request.")

    # OFFLINE: restore transaction and previous output.
    tx = Transaction.from_dict(tx_data)

    assert len(tx.context.prev_txs) == 1

    print("PASS: Previous transaction restored.")

    previous_output = previous_tx.outputs[14]

    assert previous_output.value == 147499

    print("PASS: Previous output amount verified.")
    print()

    # WIF is entered locally and is never printed or saved.
    wif = getpass.getpass("Imported-address WIF: ")

    fingerprint = transaction_fingerprint(tx)

    # OFFLINE: sign.
    signing_response = sign_imported_address_transaction(
        tx,
        wif,
        fingerprint,
    )

    assert isinstance(signing_response, str)

    response_data = json.loads(signing_response)

    assert len(response_data["signatures"]) == 1
    assert len(response_data["public_keys"]) == 1

    print()
    print("PASS: WIF signing response created.")
    print()

    # ONLINE: independently restore original request and apply response.
    signed_tx = apply_signing_response(
        signing_request,
        signing_response,
    )

    assert signed_tx.is_complete()

    print("PASS: Response accepted and transaction completed.")
    print()
    print("Signed transaction:")
    print(signed_tx.to_hex())


if __name__ == "__main__":
    main()
