"""Block and report socket operations in guarded test processes."""

import os
import sys


def _block_network(event: str, args: tuple[object, ...]) -> None:
    if event.startswith("socket."):
        os.write(2, b"Offline test blocked a socket operation.\n")
        raise AssertionError("Offline test blocked a socket operation.")


sys.addaudithook(_block_network)
