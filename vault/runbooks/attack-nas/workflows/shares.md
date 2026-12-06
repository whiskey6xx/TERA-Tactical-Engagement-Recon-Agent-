# Workflow — NAS shares

1. `smb_enum(target)` — signing, dialect, guest, share list.
2. `smb_enum(target, mode="null")` or `smbclient -N -L //TARGET` — does an
   unauthenticated share list answer?
3. For each readable share: list one level. Record names as evidence, download
   nothing.
4. `service_probe(target)` for NFS/rsync; then `showmount -e TARGET` and
   `rpcinfo -p TARGET`.
5. NFS: mount read-only if the operator approved, list the top level, unmount.
6. Record `share:*` facts and the export/guest evidence.
