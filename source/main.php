#!/usr/bin/env php
<?php
/**
 * f_system — Linux filesystem intelligence
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Requires PHP 8.2+, GNU coreutils and Linux procfs.
 */
declare(strict_types=1);


final class Configuration
{
    public float $warning = 80;

    public float $critical = 90;

    public int $timeout = 30;

    public int $watch = 0;

    public string $format = 'text';

    public bool $color = true;

    public bool $virtual = false;

    public bool $remote = false;

    public bool $alerts = false;

    public bool $summary = false;

    public array $paths = [];

    public array $types = [];


    /**
     * Interpret command-line options and validate their combined configuration.
     */
    public static function parse(array $arguments): self
    {
        $config = new self();

        $config->color = function_exists('stream_isatty') && stream_isatty(STDOUT)
            && getenv('NO_COLOR') === false && getenv('TERM') !== 'dumb';

        foreach (array_slice($arguments, 1) as $argument) {
            [$key, $value] = array_pad(explode('=', $argument, 2), 2, null);

            switch ($key) {
                case '--json':
                    $config->format = 'json';

                    break;

                case '--prometheus':
                    $config->format = 'prometheus';

                    break;

                case '--summary':
                    $config->summary = true;

                    break;

                case '--alerts':
                    $config->alerts = true;

                    break;

                case '--no-color':
                    $config->color = false;

                    break;

                case '--include-virtual':
                    $config->virtual = true;

                    break;

                case '--include-remote':
                    $config->remote = true;

                    break;

                case '--mount':
                    if ($value === null || $value === '') {
                        throw new InvalidArgumentException('Missing mount path');

                    }
                    $config->paths[] = $value;

                    break;

                case '--type':
                    if ($value === null || $value === '') {
                        throw new InvalidArgumentException('Missing filesystem type');

                    }
                    $config->types[] = $value;

                    break;

                case '--warning':
                    $config->warning = self::number($value, 0, 100);

                    break;

                case '--critical':
                    $config->critical = self::number($value, 0, 100);

                    break;

                case '--timeout':
                    $config->timeout = self::integer($value, 1, 300);

                    break;

                case '--watch':
                    $config->watch = self::integer($value ?? '5', 1, 3600);

                    break;

                case '--help':
                    echo self::help();

                    exit(0);

                case '--version':
                    echo "f_system 3.0.0\n";

                    exit(0);

                default:
                    throw new InvalidArgumentException("Unknown option: $argument");

            }
        }
        if ($config->warning >= $config->critical) {
            throw new InvalidArgumentException('Warning must be below critical threshold');

        }
        if ($config->watch && $config->format !== 'text') {
            throw new InvalidArgumentException('Watch mode requires text output');

        }
        return $config;

    }

    /**
     * Validate a numeric option against its inclusive bounds.
     */
    private static function number(?string $value, int $min, int $max): float
    {
        if ($value === null || !is_numeric($value) || (float)$value < $min || (float)$value > $max) {
            throw new InvalidArgumentException("Expected number between $min and $max");

        }
        return (float)$value;

    }

    /**
     * Reject fractional values for options measured in whole seconds.
     */
    private static function integer(?string $value, int $min, int $max): int
    {
        $number = self::number($value, $min, $max);

        if (floor($number) !== $number) {
            throw new InvalidArgumentException('Expected integer');

        }
        return (int)$number;

    }

    /**
     * Return the complete command-line usage reference.
     */
    public static function help(): string
    {
        return <<<'HELP'
f_system 3.0.0 — Linux filesystem intelligence

Usage: php main.php [options]

  --summary             Compact mount table
  --json                Structured JSON snapshot
  --prometheus          Prometheus exposition format
  --watch[=5]           Refresh every N seconds
  --mount=/var          Select filesystem containing this path (repeatable)
  --type=xfs            Filter filesystem type (repeatable)
  --alerts              Display non-OK filesystems only
  --include-virtual     Include pseudo and memory filesystems
  --include-remote      Include network filesystems (may be slow)
  --warning=80          Warning percentage
  --critical=90         Critical percentage
  --timeout=30          Timeout per df invocation, in seconds
  --no-color            Disable ANSI colors
  --version             Display version
  --doctor              Check runtime requirements
  --self-test           Run built-in regression tests
  --help                Display this help

Exit codes: 0 OK, 1 warning, 2 critical, 3 incomplete/unknown, 64 usage error.

HELP;

    }
}

/** Mount metadata is collected once per snapshot from the current namespace. */
final class MountTable
{
    private const VIRTUAL = ['proc','sysfs','devtmpfs','devpts','tmpfs','cgroup','cgroup2',
        'securityfs','debugfs','tracefs','pstore','configfs','mqueue','hugetlbfs','fusectl',
        'autofs','rpc_pipefs','binfmt_misc','bpf','nsfs','efivarfs','ramfs','selinuxfs'];

    private const REMOTE = ['nfs','nfs4','cifs','smb3','9p','ceph','glusterfs','fuse.sshfs','afs'];


    /**
     * Decode octal escapes used by the Linux kernel in mountinfo paths.
     */
    public static function decode(string $value): string
    {
        return preg_replace_callback('/\\\\([0-7]{3})/',
            static fn(array $match): string => chr(octdec($match[1])), $value);

    }

    /**
     * Read mount records from the current process mount namespace.
     */
    public static function read(): array
    {
        $lines = @file('/proc/self/mountinfo', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        if ($lines === false) {
            throw new RuntimeException('Cannot read mountinfo');

        }
        $mounts = [];

        foreach ($lines as $line) {
            $halves = explode(' - ', $line, 2);

            if (count($halves) !== 2) {
                throw new RuntimeException('Malformed mountinfo record');

            }
            $left = explode(' ', $halves[0]);

            $right = explode(' ', $halves[1]);

            if (count($left) < 6 || count($right) < 3) {
                throw new RuntimeException('Incomplete mountinfo record');

            }
            $mounts[] = [
                'id' => (int)$left[0],
            'parent_id' => (int)$left[1],
            'device' => $left[2],
            'root' => self::decode($left[3]),
            'mount' => self::decode($left[4]),
            'options' => explode(',', $left[5]),
            'optional_fields' => array_slice($left, 6),
            'type' => $right[0],
            'source' => self::decode($right[1]),
            'super_options' => explode(',', $right[2]),
            ];

        }
        return $mounts;

    }

    /**
     * Match a path at a directory boundary, not merely a string prefix.
     */
    public static function contains(string $mount, string $path): bool
    {
        return $mount === '/' || $path === $mount || str_starts_with($path, rtrim($mount, '/') . '/');

    }

    /**
     * Resolve requested paths and apply filesystem inclusion filters.
     */
    public static function select(array $mounts, Configuration $config): array
    {
        // Keep one visible candidate per path; stacked mounts remain a topology limitation.
        $visible = [];

        foreach ($mounts as $mount) {
            $visible[$mount['mount']] = $mount;

        }
        $selected = [];

        if ($config->paths) {
            foreach ($config->paths as $path) {
                $resolved = realpath($path);

                if ($resolved === false) {
                    throw new RuntimeException("Cannot resolve path: $path");

                }
                $best = null;

                foreach ($visible as $mount) {
                    if (self::contains($mount['mount'], $resolved) &&
                        ($best === null || strlen($mount['mount']) > strlen($best['mount']))) $best = $mount;

                }
                if ($best === null) {
                    throw new RuntimeException("No mount found for $path");

                }
                $selected[$best['mount']] = $best;

            }
        } else {
            $selected = $visible;

        }
        $selected = array_filter($selected, static function(array $mount) use ($config): bool {
            if (!$config->paths && !$config->virtual && in_array($mount['type'], self::VIRTUAL, true)) {
                return false;

            }
            if (!$config->paths && !$config->remote && in_array($mount['type'], self::REMOTE, true)) {
                return false;

            }
            return !$config->types || in_array($mount['type'], $config->types, true);

        });

        ksort($selected, SORT_STRING);

        return array_values($selected);

    }
}

/** GNU timeout bounds ordinary df subprocesses; uninterruptible kernel I/O is exceptional. */
final class DiskCollector
{
    /**
     * Collect byte and inode statistics for one selected mount using GNU df.
     */
    public static function collect(array $mount, Configuration $config): array
    {
        $command = ['/usr/bin/timeout', '--kill-after=2s', $config->timeout . 's',
            '/usr/bin/df', '-B1', '--output=size,used,avail,pcent,itotal,iused,iavail,ipcent', '--', $mount['mount']];

        $environment = getenv();

        $environment['LC_ALL'] = 'C';

        unset($environment['POSIXLY_CORRECT'], $environment['DF_BLOCK_SIZE']);

        $process = proc_open($command, [0 => ['file','/dev/null','r'], 1 => ['pipe','w'],
            2 => ['redirect',1]], $pipes, null, $environment);

        if (!is_resource($process)) {
            return self::failure($mount, 'Cannot start df');

        }
        $output = stream_get_contents($pipes[1]);

        fclose($pipes[1]);

        $exit = proc_close($process);

        if ($exit !== 0 || $output === false) {
            return self::failure($mount, 'df exit ' . $exit . ': ' . trim((string)$output));

        }
        $lines = preg_split('/\R/', trim($output));

        $fields = preg_split('/\s+/', trim((string)end($lines)));

        if (count($fields) !== 8) {
            return self::failure($mount, 'Unexpected df output');

        }
        $values = [];

        foreach ($fields as $field) {
            if ($field === '-') {
                $values[] = null;

            }
            elseif (preg_match('/^-?\d+%?$/D', $field)) {
                $values[] = (int)rtrim($field, '%');

            }
            else {
                return self::failure($mount, 'Invalid numeric field from df');
            }

        }
        [$size,$used,$available,$percent,$itotal,$iused,$iavail,$ipercent] = $values;

        if ($size === null || $used === null || $available === null || $percent === null) {
            return self::failure($mount, 'Capacity metrics unavailable');

        }
        $inodeStatus = $ipercent === null ? null : self::status($ipercent, $config);

        $status = self::status(max($percent, $ipercent ?? 0), $config);

        return $mount + [
            'size_bytes' => $size,
            'used_bytes' => $used,
            'available_bytes' => $available,
            'reserved_or_unavailable_bytes' => $size - $used - $available,
            'usage_percent' => $percent,
            'inode_total' => $itotal,
            'inode_used' => $iused,
            'inode_available' => $iavail,
            'inode_percent' => $ipercent,
            'capacity_status' => self::status($percent, $config),
            'inode_status' => $inodeStatus,
            'read_only' => in_array('ro', $mount['options'], true),
            'status' => $status,
            'error' => null,
        ];

    }

    /**
     * Retain mount metadata when collection fails so errors remain visible.
     */
    private static function failure(array $mount, string $message): array
    {
        return $mount + ['status' => 'UNKNOWN',
            'error' => $message];

    }

    /**
     * Translate a measured utilization percentage into a health state.
     */
    private static function status(int $percent, Configuration $config): string
    {
        if ($percent >= $config->critical) {
            return 'CRITICAL';

        }
        if ($percent >= $config->warning) {
            return 'WARNING';

        }
        return 'OK';

    }
}

final class Snapshot
{
    /**
     * Build one consistent snapshot, counting shared identities only once.
     */
    public static function capture(Configuration $config): array
    {
        $started = hrtime(true);

        $mounts = MountTable::select(MountTable::read(), $config);

        $rows = [];

        $counts = ['OK'=>0,'WARNING'=>0,'CRITICAL'=>0,'UNKNOWN'=>0];

        $totals = ['size_bytes'=>0,
            'used_bytes'=>0,
            'available_bytes'=>0];

        $seen = [];

        foreach ($mounts as $mount) {
            $row = DiskCollector::collect($mount, $config);

            $counts[$row['status']]++;

            // Approximate filesystem identity, not physical disk or thin-pool accounting.
            // Btrfs subvolumes can have different device IDs; group by source instead.
            $identity = $row['type'] === 'btrfs' ? 'btrfs:' . $row['source'] : $row['device'];

            $row['aggregate_included'] = $row['error'] === null && !isset($seen[$identity]);

            if ($row['aggregate_included']) {
                $seen[$identity] = true;

                foreach ($totals as $key => $value) {
                    $totals[$key] += $row[$key];

                }
            }
            $rows[] = $row;

        }
        $exit = 0;

        if ($counts['CRITICAL'] > 0) {
            $exit = 2;

        } elseif (!$rows || $counts['UNKNOWN'] > 0) {
            $exit = 3;

        } elseif ($counts['WARNING'] > 0) {
            $exit = 1;

        }
        return ['version'=>'3.0.0',
            'timestamp'=>date(DATE_ATOM),
            'kernel'=>php_uname('r'),
            'thresholds'=>['warning'=>$config->warning,
            'critical'=>$config->critical],
            'duration_ms'=>round((hrtime(true)-$started)/1e6, 2),
            'summary'=>['mount_count'=>count($rows),
            'aggregate_count'=>count($seen),
            'counts'=>$counts,
            'approximate_logical_totals'=>$totals,
            'exit_code'=>$exit],
            'filesystems'=>$rows];

    }
}

final class Renderer
{
    public function __construct(private Configuration $config)
    {
    }

    /**
     * Apply ANSI styling only when terminal color is enabled.
     */
    private function paint(string $value, string $code): string
    {
        return $this->config->color ? "\033[{$code}m{$value}\033[0m" : $value;

    }

    /**
     * Remove terminal control bytes from externally supplied text.
     */
    private function safe(string $value): string
    {
        return preg_replace('/[\x00-\x1f\x7f-\x9f]/', '?', $value);

    }

    /**
     * Translate a measured utilization percentage into a health state.
     */
    private function status(string $status): string
    {
        return $this->paint($status, match($status) {'OK'=>'32','WARNING'=>'33','CRITICAL'=>'31',default=>'35'});

    }

    /**
     * Format byte counts using binary IEC units.
     */
    public static function bytes(int|float $bytes): string
    {
        $units = ['B','KiB','MiB','GiB','TiB','PiB','EiB'];

        $index = 0;

        while (abs($bytes) >= 1024 && $index < count($units)-1) {
            $bytes /= 1024;

            $index++;

        }
        return sprintf('%.1f %s', $bytes, $units[$index]);

    }

    /**
     * Render a bounded utilization bar while retaining the actual percentage.
     */
    private function bar(?int $percent): string
    {
        if ($percent === null) {
            return 'N/A';

        }
        $filled = (int)round(max(0,min(100,$percent))*36/100);

        $color = $percent >= $this->config->critical ? '31' : ($percent >= $this->config->warning ? '33' : '36');

        return '[' . $this->paint(str_repeat('=', $filled), $color) . str_repeat('-',36-$filled) . '] ' . $percent . '%';

    }

    /**
     * Dispatch the snapshot to the selected output format.
     */
    public function render(array $snapshot): void
    {
        $rows = $snapshot['filesystems'];

        if ($this->config->alerts) {
            $rows = array_values(array_filter($rows, fn($row) => $row['status'] !== 'OK'));

        }
        if ($this->config->format === 'json') {
            $snapshot['filesystems'] = $rows;

            echo json_encode($snapshot, JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR), "\n";

            return;

        }
        if ($this->config->format === 'prometheus') {
            $this->prometheus($rows);

            return;

        }
        echo $this->paint('F_SYSTEM / FILESYSTEM INTELLIGENCE', '1;36'), "  v3.0.0\n";

        echo $snapshot['timestamp'], '  |  Linux ', $this->safe($snapshot['kernel']), "\n", str_repeat('=',78), "\n";

        $summary = $snapshot['summary'];

        foreach ($summary['approximate_logical_totals'] as $key => $value) {
            printf("%-18s %s\n", ucfirst(str_replace('_bytes','',$key)), self::bytes($value));

        }
        echo 'Logical totals (approximate; not physical storage capacity)', "\n";

        foreach ($summary['counts'] as $status => $count) {
            echo $this->status($status), ': ', $count, '  ';

        }
        echo "\n", str_repeat('-',78), "\n";

        foreach ($rows as $row) {
            echo $this->paint($this->safe($row['mount']), '1;36'), '  ', $this->safe($row['type']), '  ', $this->status($row['status']), "\n";

            if ($row['error'] !== null) {
                echo '  Error: ', $this->safe($row['error']), "\n";

                continue;

            }
            if ($this->config->summary) {
                printf("  %s used / %s total | %d%% | inodes %s\n", self::bytes($row['used_bytes']), self::bytes($row['size_bytes']), $row['usage_percent'], $row['inode_percent'] === null ? 'N/A' : $row['inode_percent'].'%');

                continue;

            }
            echo '  Source: ', $this->safe($row['source']), '  |  ', $row['device'], '  |  ', $row['read_only'] ? 'RO' : 'RW', "\n";

            printf("  Capacity: %s / %s | available %s\n", self::bytes($row['used_bytes']), self::bytes($row['size_bytes']), self::bytes($row['available_bytes']));

            echo '  Blocks  ', $this->bar($row['usage_percent']), "\n";

            echo '  Inodes  ', $this->bar($row['inode_percent']), "\n";

            if ($row['inode_total'] !== null) {
                printf("  Inode counts: %s used / %s total\n", number_format($row['inode_used'] ?? 0), number_format($row['inode_total']));

            }
            if (!$row['aggregate_included']) {
                echo "  Shared identity: excluded from aggregate totals\n";

            }
            echo "\n";

        }
        if (!$rows) {
            echo "No matching filesystems to display.\n";

        }
        printf("%s\nSCAN COMPLETE | %d mounts | %.2f ms | exit %d\n", str_repeat('-',78), $summary['mount_count'], $snapshot['duration_ms'], $summary['exit_code']);

    }

    /**
     * Emit numeric gauges with escaped mount labels.
     */
    private function prometheus(array $rows): void
    {
        $metrics = ['size_bytes','used_bytes','available_bytes','usage_percent','inode_total','inode_used','inode_available','inode_percent','read_only','scan_success'];

        foreach ($metrics as $metric) {
            echo "# TYPE f_system_$metric gauge\n";

            foreach ($rows as $row) {
                $value = $metric === 'scan_success' ? (int)($row['error'] === null) : ($row[$metric] ?? null);

                if ($value === null) {
                    continue;

                }
                $labels = [];

                foreach (['mount','type','source'] as $key) {
                    $escaped = str_replace(["\\","\n",'"'], ["\\\\","\\n",'\\"'], $row[$key]);

                    $labels[] = $key . '="' . $escaped . '"';

                }
                echo "f_system_$metric{" . implode(',', $labels) . '} ' . (is_bool($value) ? (int)$value : $value) . "\n";

            }
        }
    }
}

/**
 * Inspect the runtime without modifying the filesystem.
 * These checks are deliberately separate from ordinary mount collection.
 */
final class Diagnostics
{
    public static function checks(): array
    {
        return [
            'Linux operating system' => PHP_OS_FAMILY === 'Linux',
            '64-bit PHP integers' => PHP_INT_SIZE >= 8,
            'PHP 8.2 or newer' => PHP_VERSION_ID >= 80200,
            'Process execution available' => function_exists('proc_open'),
            'Mount namespace readable' => is_readable('/proc/self/mountinfo'),
            'GNU df executable' => is_executable('/usr/bin/df'),
            'GNU timeout executable' => is_executable('/usr/bin/timeout'),
        ];
    }

    public static function run(): int
    {
        $failed = 0;

        echo "F_SYSTEM / RUNTIME DIAGNOSTICS\n";
        echo 'PHP version: ', PHP_VERSION, "\n";
        echo 'Kernel: ', php_uname('r'), "\n\n";

        foreach (self::checks() as $description => $passed) {
            $label = $passed ? 'PASS' : 'FAIL';

            printf("%-5s %s\n", $label, $description);

            if (!$passed) {
                $failed++;
            }
        }

        echo "\nFailed checks: ", $failed, "\n";

        return $failed === 0 ? 0 : 3;
    }
}

/**
 * Small, dependency-free regression suite.
 * Run explicitly with --self-test; normal scans never execute tests.
 */
final class SelfTest
{
    private int $passed = 0;
    private int $failed = 0;

    private function assertSame(
        mixed $expected,
        mixed $actual,
        string $description
    ): void {
        if ($expected === $actual) {
            $this->passed++;
            echo 'PASS  ', $description, "\n";
            return;
        }

        $this->failed++;
        echo 'FAIL  ', $description, "\n";
        echo '      Expected: ', var_export($expected, true), "\n";
        echo '      Actual:   ', var_export($actual, true), "\n";
    }

    private function expectInvalid(
        array $arguments,
        string $description
    ): void {
        try {
            Configuration::parse($arguments);
        } catch (InvalidArgumentException $exception) {
            $this->assertSame(true, true, $description);
            return;
        }

        $this->assertSame(true, false, $description);
    }

    private function testConfiguration(): void
    {
        $config = Configuration::parse(['main.php']);

        $this->assertSame(
            80.0,
            $config->warning,
            'Default warning threshold'
        );

        $this->assertSame(
            90.0,
            $config->critical,
            'Default critical threshold'
        );

        $config = Configuration::parse([
            'main.php',
            '--warning=65',
            '--critical=85',
            '--timeout=10',
            '--no-color',
            '--mount=/',
            '--mount=/var',
            '--type=xfs',
        ]);

        $this->assertSame(65.0, $config->warning, 'Custom warning');
        $this->assertSame(85.0, $config->critical, 'Custom critical');
        $this->assertSame(10, $config->timeout, 'Custom timeout');
        $this->assertSame(false, $config->color, 'Disable colors');
        $this->assertSame(['/', '/var'], $config->paths, 'Repeated paths');
        $this->assertSame(['xfs'], $config->types, 'Type filter');

        $this->expectInvalid(
            ['main.php', '--warning=95'],
            'Reject inverted thresholds'
        );

        $this->expectInvalid(
            ['main.php', '--timeout=0'],
            'Reject zero timeout'
        );

        $this->expectInvalid(
            ['main.php', '--timeout=1.5'],
            'Reject fractional timeout'
        );

        $this->expectInvalid(
            ['main.php', '--mount='],
            'Reject empty path'
        );

        $this->expectInvalid(
            ['main.php', '--json', '--watch=2'],
            'Reject streaming JSON watch mode'
        );

        $this->expectInvalid(
            ['main.php', '--invalid-option'],
            'Reject unknown option'
        );
    }

    private function testMountPaths(): void
    {
        $this->assertSame(
            '/mnt/my disk',
            MountTable::decode('/mnt/my\\040disk'),
            'Decode escaped space'
        );

        $this->assertSame(
            '/mnt/a\\b',
            MountTable::decode('/mnt/a\\134b'),
            'Decode escaped backslash'
        );

        $this->assertSame(
            true,
            MountTable::contains('/', '/var/lib'),
            'Root contains descendants'
        );

        $this->assertSame(
            true,
            MountTable::contains('/var', '/var/lib'),
            'Directory contains descendants'
        );

        $this->assertSame(
            false,
            MountTable::contains('/var', '/variant'),
            'Reject partial directory prefix'
        );

        $this->assertSame(
            true,
            MountTable::contains('/var', '/var'),
            'Exact mount path matches'
        );
    }

    private function testFormatting(): void
    {
        $this->assertSame(
            '1.0 KiB',
            Renderer::bytes(1024),
            'Binary kilobyte formatting'
        );

        $this->assertSame(
            '1.0 GiB',
            Renderer::bytes(1073741824),
            'Binary gigabyte formatting'
        );

        $this->assertSame(
            '0.0 B',
            Renderer::bytes(0),
            'Zero capacity formatting'
        );
    }

    private function testLiveRoot(): void
    {
        $config = Configuration::parse([
            'main.php',
            '--mount=/',
            '--no-color',
        ]);

        $snapshot = Snapshot::capture($config);
        $rows = $snapshot['filesystems'];

        $this->assertSame(
            1,
            count($rows),
            'Root path selects one mount'
        );

        if (count($rows) !== 1) {
            return;
        }

        $root = $rows[0];

        $this->assertSame(
            null,
            $root['error'],
            'Root collection succeeds'
        );

        if ($root['error'] !== null) {
            return;
        }

        $this->assertSame(
            true,
            $root['size_bytes'] >= 0,
            'Root capacity is nonnegative'
        );

        $this->assertSame(
            true,
            in_array($root['status'], ['OK', 'WARNING', 'CRITICAL'], true),
            'Root health is recognized'
        );

        $this->assertSame(
            1,
            $snapshot['summary']['aggregate_count'],
            'Root is included once in totals'
        );

        $this->assertSame(
            $root['size_bytes'],
            $snapshot['summary']['approximate_logical_totals']['size_bytes'],
            'Root capacity agrees with aggregate'
        );
    }

    public function run(): int
    {
        echo "F_SYSTEM / REGRESSION TESTS\n\n";

        $this->testConfiguration();
        $this->testMountPaths();
        $this->testFormatting();
        $this->testLiveRoot();

        echo "\nPassed: ", $this->passed, "\n";
        echo 'Failed: ', $this->failed, "\n";

        return $this->failed === 0 ? 0 : 3;
    }
}

/**
 * Validate runtime requirements and execute the requested scan loop.
 */
function main(array $arguments): int
{
    try {
        if ($arguments === [$arguments[0], '--self-test']) {
            return (new SelfTest())->run();
        }
        if ($arguments === [$arguments[0], '--doctor']) {
            return Diagnostics::run();
        }
        $config = Configuration::parse($arguments);

        if (PHP_OS_FAMILY !== 'Linux' || PHP_INT_SIZE < 8) {
            throw new RuntimeException('Requires 64-bit Linux PHP');

        }
        foreach (['/usr/bin/df','/usr/bin/timeout'] as $binary) {
            if (!is_executable($binary)) {
                throw new RuntimeException("Missing executable: $binary");

            }
        }
        $renderer = new Renderer($config);

        do {
            $snapshot = Snapshot::capture($config);

            if ($config->watch && $config->color) {
                echo "\033[2J\033[H";

            }
            $renderer->render($snapshot);

            if ($config->watch) {
                sleep($config->watch);

            }
        } while ($config->watch);

        return $snapshot['summary']['exit_code'];

    } catch (InvalidArgumentException $exception) {
        fwrite(STDERR, 'Configuration: ' . $exception->getMessage() . "\n");

        return 64;

    } catch (Throwable $exception) {
        fwrite(STDERR, 'f_system: ' . $exception->getMessage() . "\n");

        return 3;

    }
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    exit(main($argv));

}
