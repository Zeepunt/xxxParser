# 运行 (MSYS2 + Windows)

创建虚拟环境

```shell
python -m venv venv
```
激活虚拟环境

```shell
source venv/Scripts/activate
```

退出虚拟环境

```shell
source venv/Scripts/deactivate
```

安装依赖

```shell
pip install -r requirements.txt
```

记录依赖

```shell
pip freeze > requirements.txt
```

# 注意事项

1. 需要预先设置的密钥：`AppKey`、`AppSKey` 和 `NwkSKey`。

   ```python
   g_app_key  = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
   g_app_skey = bytes()
   g_nwk_skey = bytes()
   ```

   app_key 是一定要手动设置的，app_skey 和 nwk_skey 可以选择自动设置或手动设置。

   - 如果是自动设置：需要依次解析 `JoinRequest` 帧数据、`JoinAccept` 帧数据