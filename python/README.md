# pyxrayex

```powershell
pip install pyxrayex-26.11.9-py3-none-win_amd64.whl
```

```python
import pyxrayex

pyxrayex.start()  # 读取 sys.argv，例如 python run_xray.py -c config.json
```

也可以直接：

```powershell
python -m pyxrayex -c config.json
```

用法与 `xray -c config.json` 相同，Ctrl+C 停止；`geoip.dat` / `geosite.dat` 放在同目录即可。
