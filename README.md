# portguard 🛡️

**Who is listening on that port — and how do I free it safely?**
portguard lists listening ports with their processes, checks a single port,
sorts by memory usage, and terminates the process holding a port — but only
when you explicitly say `--yes`.

Zero runtime dependencies: Python 3.10+ standard library only.
Works on Windows (`netstat -ano`), Linux (`ss -tulnp`, falling back to
`netstat -tulnp`) and macOS (`lsof`).

[中文说明](#中文说明) · [Browser demo / 浏览器演示](docs/index.html) — paste
netstat/ss/lsof output and parse it locally in your browser (pure JS, no CDN).

## Install

```bash
git clone https://github.com/manwcismo/portguard.git
cd portguard
pip install .
# or run without installing:
PYTHONPATH=src python3 -m portguard list
```

## Usage

```bash
portguard                       # same as `portguard list`
portguard list                  # all listening ports + processes + memory
portguard list --sort memory    # biggest memory first (also: port|pid|process)
portguard list --protocol udp --json
portguard list --port 8000      # only this port
portguard check 8000            # who owns port 8000? (exit 1 = free)
portguard kill 8000             # dry run: shows what WOULD be terminated
portguard kill 8000 --yes       # actually terminate it (SIGTERM / taskkill)
portguard kill 8000 --yes --force   # SIGKILL / taskkill /F
portguard kill --pid 1234 --yes # terminate by PID instead of port
```

Example:

```
$ portguard check 8000
PROTO  ADDRESS    PORT  STATE   PID   PROCESS  MEMORY
TCP    127.0.0.1  8000  LISTEN  5678  python3  19.6 MiB

$ portguard kill 8000
PROTO  ADDRESS    PORT  STATE   PID   PROCESS  MEMORY
TCP    127.0.0.1  8000  LISTEN  5678  python3  19.6 MiB

Dry run: would terminate PID(s) 5678 (port 8000). Re-run with --yes to actually do it.
```

### Inspect saved output from another machine

```bash
ss -tulnp > ports.txt           # on the other machine
portguard list --input ports.txt            # format auto-detected
portguard check 22 --input ports.txt --format ss
netstat -ano | portguard list --input -     # stdin works too
```

`kill --yes` is refused together with `--input`: PIDs in a saved snapshot
don't belong to this machine.

Exit codes: `0` success; `1` for "port is free / nothing to kill / kill
refused or failed"; `2` for usage errors (including a port outside
1-65535) and for failing to query the system at all.

## Safety

- `kill` is a **dry run by default**; nothing dies without `--yes`.
- PID 0, PID 1 and portguard itself are never terminated.
- Graceful first (`SIGTERM` / `taskkill`); `--force` escalates
  (`SIGKILL` / `taskkill /F`).

## Python API

```python
from portguard import parse_auto

entries = parse_auto(open("ports.txt").read())   # format auto-detected
for e in entries:
    print(e.protocol, e.local_address, e.local_port, e.pid, e.process)
```

`parse_netstat` / `parse_ss` / `parse_lsof` parse one known format.

## How it works

The parsers are pure functions (`src/portguard/parsers.py`): text in,
`PortEntry` list out — Windows/Linux `netstat`, Linux `ss` (including
multi-process rows) and macOS/Linux `lsof`, IPv4 and IPv6. Memory is RSS:
`/proc/<pid>/status` on Linux, `ps -o rss=` on macOS, `tasklist` on Windows.

## Limitations

- Seeing other users' processes usually needs `sudo` (Linux/macOS) or an
  Administrator terminal (Windows); without it, PID/process may be blank.
- Process names come from the underlying tool and may be truncated
  (e.g. `lsof` command names, Linux `netstat` program names); a Linux
  `netstat` program name containing spaces cannot be parsed reliably.
  Windows `netstat` provides PIDs only, so the process column is empty
  there.
- Memory is a snapshot of RSS at query time, not a live monitor.
- UDP has no LISTEN state; bound UDP sockets are shown as-is.

## Development

```bash
python3 -m unittest discover -s tests -v
```

Tests are sample-output driven (captured Windows/Linux/macOS formats) and
never touch real processes: subprocess and `os.kill` are mocked.

## License

MIT © manwcismo. See [LICENSE](LICENSE).

---

## 中文说明

**谁占了这个端口？怎么安全地把它释放掉？**
portguard 列出所有监听端口及其进程、按端口查询占用、按内存占用排序，
并能结束占用某端口的进程——但必须显式加 `--yes` 才会真动手，默认只是预演。

零运行时依赖：仅用 Python 3.10+ 标准库。
支持 Windows（`netstat -ano`）、Linux（`ss -tulnp`，无 ss 时回退
`netstat -tulnp`）、macOS（`lsof`）。

[浏览器演示](docs/index.html)：把 netstat/ss/lsof 输出粘贴进去，
在本地浏览器解析展示（纯 JS，无 CDN，不上传数据）。

### 安装

```bash
git clone https://github.com/manwcismo/portguard.git
cd portguard
pip install .
# 或免安装直接跑：
PYTHONPATH=src python3 -m portguard list
```

### 用法

```bash
portguard                       # 等同于 portguard list
portguard list                  # 列出全部监听端口 + 进程 + 内存
portguard list --sort memory    # 按内存从大到小（也可 port|pid|process）
portguard list --protocol udp --json
portguard list --port 8000      # 只看这个端口
portguard check 8000            # 查 8000 端口被谁占用（退出码 1 = 空闲）
portguard kill 8000             # 预演：只显示将要结束谁，不动手
portguard kill 8000 --yes       # 真正结束（SIGTERM / taskkill）
portguard kill 8000 --yes --force   # 强杀（SIGKILL / taskkill /F）
portguard kill --pid 1234 --yes # 按 PID 结束，而不是按端口
```

### 查看别的机器保存下来的输出

```bash
ss -tulnp > ports.txt           # 在另一台机器上
portguard list --input ports.txt            # 格式自动识别
portguard check 22 --input ports.txt --format ss
netstat -ano | portguard list --input -     # 也支持标准输入
```

`--input` 与 `kill --yes` 不能同用：快照里的 PID 不属于本机，拒绝执行以防误杀。

退出码：`0` 成功；`1` 表示端口空闲/无可结束/拒绝或结束失败；
`2` 表示参数错误（包括端口不在 1-65535）或根本查不到系统状态。

### 安全设计

- `kill` **默认预演**，没有 `--yes` 谁都不会被结束。
- PID 0、PID 1 和 portguard 自身永远不会被结束。
- 先温和结束（`SIGTERM` / `taskkill`），`--force` 才强杀
  （`SIGKILL` / `taskkill /F`）。

### 原理

解析器是纯函数（`src/portguard/parsers.py`）：文本进、`PortEntry` 列表出，
覆盖 Windows/Linux 的 `netstat`、Linux 的 `ss`（含一行多进程）、
macOS/Linux 的 `lsof`，IPv4/IPv6 都支持。内存为 RSS：
Linux 读 `/proc/<pid>/status`，macOS 用 `ps -o rss=`，Windows 用 `tasklist`。

### 限制

- 查看其他用户的进程通常需要 `sudo`（Linux/macOS）或管理员终端
  （Windows），否则 PID/进程名可能为空。
- 进程名来自底层工具，可能被截断（如 `lsof` 的命令名、Linux
  `netstat` 的程序名）；Windows `netstat` 只给 PID，进程列为空。
- 内存是查询瞬间的 RSS 快照，不是实时监控。
- UDP 没有 LISTEN 状态，已绑定的 UDP 套接字会直接列出。

### 开发

```bash
python3 -m unittest discover -s tests -v
```

测试由三平台样本输出驱动，绝不触碰真实进程（子进程与 `os.kill` 均已 mock）。

### 许可证

MIT © manwcismo，见 [LICENSE](LICENSE)。
