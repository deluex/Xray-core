# pyxrayex

把 Xray-core 作为**共享库**加载到 Python 进程内运行，不启动独立的 `xray.exe` 子进程。

适用场景：机器上禁止未签名可执行文件联网，但允许已签名的 Python 解释器联网。
此时由 `python.exe` 加载 wheel 内置的 `xray.dll`，网络出口归属于 Python 进程。

> 说明：本方案只规避“未签名 exe”这一条限制；如果端点策略同时拦截未签名 DLL，
> 仍然可能被阻断。

## 构建 wheel（Windows x64）

在 Windows 上需要 Go 1.27 与 MinGW-w64：

```powershell
# 1. 构建原生库，输出 python/pyxrayex/xray.dll
python python/build_native.py --target windows-amd64

# 2. 构建 wheel
python -m pip install build
python -m build --wheel python

# 产物：python/dist/pyxrayex-26.11.9-py3-none-win_amd64.whl
```

Linux 本地调试可构建 `libxray.so`（不发布）：

```bash
python3 python/build_native.py --target linux-amd64
```

## 安装与使用

发布包 `pyxrayex-windows-64.zip` 的结构：

```text
pyxrayex-windows-64.zip
├── pyxrayex-26.11.9-py3-none-win_amd64.whl
├── geoip.dat
├── geosite.dat
├── README.md
└── LICENSE
```

```powershell
# 解压后安装 wheel
pip install pyxrayex-26.11.9-py3-none-win_amd64.whl
```

`geoip.dat` / `geosite.dat` 不在 wheel 内，作为独立文件方便单独升级。运行时按以下顺序
查找：显式 `asset_dir` → 环境变量 `xray.location.asset` → 当前工作目录 → Python
启动脚本所在目录。保持 dat 文件与启动脚本同目录即可零配置使用。

## 常驻启动脚本

仓库提供 `examples/run_xray.py`（发布 zip 中也会带上）：

```powershell
python run_xray.py config.json
python run_xray.py config.json --asset-dir D:\xray-data
```

脚本会启动内核、打印版本、保持进程常驻，并在 Ctrl+C / SIGTERM 时调用 `xray.stop()`。

```python
from pyxrayex import Xray

config = {
    "log": {"loglevel": "warning"},
    "inbounds": [{
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": 1080,
        "protocol": "socks",
        "settings": {"udp": True},
    }],
    "outbounds": [{"tag": "direct", "protocol": "freedom"}],
}

with Xray(config) as xray:
    # 进程内运行，直接使用 127.0.0.1:1080
    ...
```

也可以传 JSON/JSONC 字符串或配置文件路径：

```python
from pathlib import Path
from pyxrayex import Xray

xray = Xray(Path("config.jsonc"))
xray.start()
try:
    ...
finally:
    xray.stop()
```

## API

| 接口 | 说明 |
|---|---|
| `Xray(config, *, asset_dir=None)` | 创建实例，不启动 |
| `Xray.start()` | 启动；失败抛 `XrayError` |
| `Xray.stop()` | 停止；幂等 |
| `Xray.is_running` | 当前进程是否有实例在运行 |
| `pyxrayex.start(config)` | 创建并启动，返回 `Xray` |
| `pyxrayex.version()` | 返回内核版本与构建信息 |
| `pyxrayex.is_running()` | 模块级运行状态 |

- 配置支持 `dict`、JSON/JSONC 字符串、`bytes`、`os.PathLike`。
- `asset_dir` 会写入 `xray.location.asset`。不传时自动在 CWD 和启动脚本目录查找
  `geoip.dat` / `geosite.dat`；更新 geodata 只需替换这两个文件，无需重装 wheel。
- 日志由配置的 `log` 块控制，默认输出到宿主进程的 stdout。

## 已知限制

- **同进程只允许一个运行实例**。日志 handler、system dialer、geodata 缓存都是进程级状态；
  `stop()` 后再 `start()` 新实例是可行的。
- 不支持 TUN（本构建不提供 TUN 配置模板）；需要 TUN 时请使用独立进程版本。
- Go 代码中的 panic 已在导出函数边界 recover，但后台 goroutine 的 panic 仍可能终结宿主进程。
- 不建议注册 `atexit` 自动 stop，避免解释器退出阶段与 Go runtime 清理互相等待。
