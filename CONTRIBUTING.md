# Contributing

感谢你对 Log Triage Kit 的兴趣。

## 开发环境

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
```

## 开发流程

1. 为改动创建独立分支
2. 保持实现以标准库优先
3. 为行为变化补充或更新测试
4. 在提交前运行全部测试
5. 更新 README 或示例，确保使用方式清晰

## 测试

```bash
python -m unittest discover -s tests -t .
```

## 提交建议

- 保持提交粒度小且聚焦
- 提交信息建议使用动词开头
- 若引入新规则，请补充示例日志和预期结果

## 行为准则

请保持建设性、尊重和可协作的沟通方式。
