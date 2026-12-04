# in-toto-golang build fix (web build only)

`in-toto-golang` v0.11.0 does not compile for WebAssembly (`GOOS=js`): its
`in_toto/util_unix.go` is built for every non-Windows system, and `js` has no
`access(2)`. Upstream fixed this after v0.11.0 in commit
[`5e2a46e`](https://github.com/in-toto/in-toto-golang/commit/5e2a46eac0c50c866645d915d2876ddf0252ea4e)
("Fix build target logic in util files"), which is not yet in a release.

`web/build.sh` overlays the two files from that commit onto the vendored
v0.11.0 (`go build -overlay`), for the WebAssembly build only:

| File | Upstream path at 5e2a46e | SHA-256 |
|---|---|---|
| `util_unix.go` | `in_toto/util_unix.go` | `8eba741b602de432ee3ff9d9e85d5a8614217fc6326a2952a78636322b489195` |
| `util_other.go` | `in_toto/util_other.go` | `f0d99800d5ef439131e58eb8dc1bbd3bfb11e16159ad2f0b9a361297bf58d0b4` |

The command-line tool is built without them (the go command skips directories
whose names start with "_", so they are not part of the module's packages).
Drop this directory when a release of in-toto-golang carries the fix.

The files are in-toto-golang's, under the Apache License 2.0
(see `LICENSE` in that repository and this repository's `NOTICE`).
