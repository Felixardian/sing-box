# SBR core

This is the SBR core branch: SagerNet/sing-box `v1.15.0-beta.1` (`f2f39e661e5cdc0afa08e5b5a35a2b8a0b736798`) with SBR patches and libbox bindings committed in place. The SBR app consumes it as the `core` git submodule.

| Path | Content |
| --- | --- |
| `sing-tun/` | `github.com/sagernet/sing-tun` `v0.9.7-0.20261210153315-5f062b671157` with `patches/sing-tun-android-ingress.patch` and its regression test |
| `sing-vmess/` | `github.com/sagernet/sing-vmess` `v0.2.9-0.20261130040717-f97239c0f17e` with `patches/sing-vmess-vision-pointer.patch` and its regression tests |
| `regexp2/` | `github.com/dlclark/regexp2/v2` `v2.11.0` with `patches/regexp2-cancel.patch` and `sbr_context.go` |
| `goja/` | `github.com/dop251/goja` `v0.0.0-20261102223426-a177d211bf60` with `patches/goja-regexp-cancel.patch` and `sbr_regexp_interrupt.go` |
| `patches/` | The dependency patches above, kept for rebasing when a pinned dependency changes |
| `xhttp/` | Provenance of the XHTTP and VLESS Encryption port |
| `verify.py` | Checks every copy against the module hash of its pinned version |

`go.mod` points the four modules at these copies with local `replace` directives. `python3 .sbr/verify.py` reverses each patch on a scratch copy of the tracked files, checks the required version in `go.mod`, removes the files SBR adds and compares the result with the Go module hash (`h1`) of the pinned version; SBR's core setup runs it before every test and build.

To move to a new sing-box tag, rebase the commits after the upstream tag onto it. To change a pinned dependency, replace its copy with the new module source, reapply the matching patch and update the version and hash in `verify.py`. Add a copy with `git add -f`: sing-tun and regexp2 ignore files that they ship.
