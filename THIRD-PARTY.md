# Other people's work in this repository

| What | Where | License |
|---|---|---|
| rPGP 0.23.0, changed as shown in `vendor/pgp-vantakey.patch` | `vendor/pgp/` | MIT or Apache 2.0 (both texts are in that folder) |
| Chakra Petch | `app/Vantakey/Fonts/` | SIL Open Font License 1.1 (`OFL-Chakra-Petch.txt`) |
| IBM Plex Sans | `app/Vantakey/Fonts/` | SIL Open Font License 1.1 (`OFL-IBM-Plex.txt`) |
| BIP 39 English word list | `core/src/words.txt` | MIT |
| Sample keys and messages from RFC 9980 | `core/vectors/v4-*`, `core/vectors/v6-*` | Revised BSD, as IETF code components |

The other Rust libraries are downloaded when the engine is built. `core/Cargo.lock`
lists every one with its exact version and checksum.
