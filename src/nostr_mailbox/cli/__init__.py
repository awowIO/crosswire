"""The command line: `nostr-mailbox …`, also installed as `crosswire …`.

    commands   the argparse tree and every command; `main` and `build_parser`
    selfhost   `relay init` / `relay probe`: the Compose stack it writes (stack/)
    output     peer-controlled text made safe to print; signed bytes stay intact

`nostr_mailbox.cli` stands for `commands` (see `nostr_mailbox._compat.stand_for`):
`cli.main`, the `nostr_mailbox.cli:main` entry point, and a patch of any other name
reach that module.
"""
from .._compat import stand_for

stand_for(__name__, "commands")
del stand_for
