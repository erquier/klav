# Windows port

## Status

Milestone 1: the crates build and their portable tests pass on Windows.
`klav` refuses to run there unless `KLAV_WINDOWS_PREVIEW=1`, and `klavd`
refuses to serve: the file protections and the transport are not built yet.
Use test data only.

## Not on Windows

- `klav sandbox`, `klav proxy local`, `klav inject --fifo`
- the `klav-proxy` and `klav-forward` programs

## Line endings

`.gitattributes` makes every checked-in text file LF in every working tree,
and marks the files whose exact bytes are signed or checked
(`deploy/nitro/manifests/*`, `docs/vectores/**`) as `-text`, so Git never
converts them. Without it, a Windows checkout with `core.autocrlf=true`
turns the signed manifests into CRLF and their signatures stop verifying.

## Tests that run only on Unix

| Test or module | Why |
|---|---|
| `klav-sdk` `secret_file::tests` | file modes, symlinks and hard-link errors |
| `klav-sdk` `config::tests::a_config_others_can_change_is_refused` | it checks Unix file modes |
| `klav-cli` `clients::files::tests::links_are_followed_and_dangling_ones_refused` | symlinks |
| `klav-cli` `clients::tests::system_directories_on_path_are_read_under_the_root` | it sets Unix executable bits and reads a Unix `PATH` |
| `klav-cli` `clients::tests::this_klavs_own_path_is_shown_even_with_spaces` | the paths are the macOS app's, and `command_shown` only knows paths that start with `/` until the Windows client paths land (milestone 4) |
| `klav-cli` `commands::env::tests::scan_never_follows_links_or_takes_directories` | symlinks |
| `klav-cli` `project::tests::files_cannot_leave_the_project_through_a_link` | symlinks |
| `klav-cli` `commands::inject` tests | they exercise the named-pipe and file-cleanup paths, which are Unix-only for now |
| `klav-cli` integration tests | they need `klavd`, which does not serve on Windows yet |

Some tests that do run on Windows skip their file-mode assertions there
(`0o600` and `0o700` checks): Windows has no such modes yet.

## Known gaps in the tests

The integration tests of `klav-server`, `klav-client`, `klav-sdk`,
`klav-daemon` and `klav-ffi` still write their SQLite URLs as
`sqlite://<path>`, which Windows parses as a host and a port. The library
tests use `db::sqlite_url` instead (`sqlite:///C:/dir/file.db` on Windows,
the same URL as before on Unix). The integration tests are not part of
milestone 1, because they start `klavd` or `klav-server`.
