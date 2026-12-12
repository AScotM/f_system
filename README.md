# f_system

Linux filesystem intelligence utility written in PHP.

## Requirements

- 64-bit Linux, PHP CLI 8.2 or newer
- GNU coreutils (`df`, `timeout`)
- `/proc/self/mountinfo`

No Composer packages or root privileges required.

## Usage

```sh
php main.php
php main.php --summary
php main.php --json
php main.php --prometheus
php main.php --watch=5
php main.php --mount=/var
php main.php --type=xfs
php main.php --alerts
php main.php --help
```

Thresholds default to 80% warning and 90% critical. Both block and inode pressure contribute to health. Unknown scans take precedence in the exit status. Exit codes: 0 healthy, 1 warning, 2 critical, 3 incomplete, 64 invalid arguments.

Virtual and known network filesystems are excluded by default; explicitly selected paths bypass those exclusions. Metrics describe the current mount namespace. Logical capacity totals are approximate: device identity deduplication is not physical disk, thin-pool, overlay or quota accounting. Stacked mounts and topology changes may affect results. Timeout applies per df invocation and cannot guarantee recovery from uninterruptible kernel I/O. Collection is sequential. JSON and Prometheus output can contain local mount paths and sources; review before sharing.

## License

GPL-3.0-or-later.

## Diagnostics

Run `php main.php --doctor` and `php main.php --self-test`.
