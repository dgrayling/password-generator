# pass

A command-line generator for secure passwords and passphrases.

```sh
pass                      # a passphrase, e.g. maRble7tuLip#Orbit=3vapor
pass phrase -w 5 -c 3     # three 5-word passphrases
pass random -l 24         # random characters, e.g. F/z8[T&rn_Ad$s+#
pass random --no-ambiguous --no-symbols
pass plain                # letters and digits only, for picky validators
```

Every mode rejects passwords containing obvious sequences (abc, 321, qwe, aaa, ...).
Passphrases use the [EFF large wordlist](https://www.eff.org/dice).

## Install

Download `pass` from the [latest release](../../releases/latest), or build it:

```sh
cargo install --path .
```

## License

Copyright © 2026 Daniel Grayling. All rights reserved. This is proprietary software: see [LICENSE](LICENSE). It is provided as is, without warranty, and the author accepts no liability for its use.

Passphrase words: [EFF Large Wordlist](https://www.eff.org/dice), © Electronic Frontier Foundation, [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
