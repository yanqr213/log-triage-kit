# 日志巡检工具包 / Log Triage Kit

Log Triage Kit 是一个本地优先的日志巡检与归因 CLI，面向开发者、SRE 与独立开发者，帮助你在 CI、值班排障和事故复盘中快速从混合日志里找出真正值得关注的问题。

它支持读取 `nginx`、应用日志、`jsonl` 和普通文本日志，按规则识别以下问题：

- 错误激增
- 慢请求
- 状态码异常
- 重复堆栈
- 可疑 IP / User-Agent
- 时间窗口摘要

输出既支持机器可读的 JSON，也支持适合归档和分享的 Markdown 报告。

## 特性

- 本地优先，无需外部服务
- Python 标准库实现，便于在受限环境和 CI 中运行
- 自动识别多种日志格式，也支持显式指定格式
- 支持自定义规则文件
- 支持故障门禁：当扫描结果达到阈值时返回非零退出码
- 自带示例日志、示例规则与可运行测试

## 安装

要求：

- Python 3.11 或更高版本

本地安装：

```bash
python -m pip install .
```

开发模式安装：

```bash
python -m pip install -e .
```

## 快速开始

初始化一份规则文件：

```bash
log-triage-kit init-rules --output rules.json
```

扫描示例日志并输出 Markdown 报告：

```bash
log-triage-kit scan examples/logs --rules examples/rules/default-rules.json --format markdown --output report.md
```

输出 JSON：

```bash
log-triage-kit scan examples/logs --rules examples/rules/default-rules.json --format json
```

只看时间窗口摘要：

```bash
log-triage-kit summarize examples/logs --window 15m --format markdown
```

把 JSON 报告转成更适合阅读的解释型 Markdown：

```bash
log-triage-kit explain report.json --format markdown
```

当结果中存在 `high` 或更高严重度时让命令失败：

```bash
log-triage-kit scan examples/logs --rules examples/rules/default-rules.json --fail-on severity:high
```

## 命令说明

### `scan`

扫描一个或多个文件/目录，输出完整巡检报告。

常用参数：

- `paths...`：要扫描的文件或目录
- `--rules`：规则文件路径，JSON 格式
- `--format json|markdown`：输出格式
- `--output`：将结果写入文件
- `--fail-on`：失败条件，如 `severity:high`、`issue-count:3`
- `--window`：时间窗口大小，默认 `15m`
- `--top`：报告中每类问题保留的样本数，默认 `5`

### `summarize`

只计算时间窗口统计与总体摘要，适合快速了解一批日志的大致健康度。

### `explain`

读取 `scan` 生成的 JSON 报告，并输出面向人的解释文本。适合在事故复盘或 PR/CI 注释中直接展示。

### `init-rules`

生成内置规则模板，作为项目起点。

## 规则文件格式

规则文件是一个 JSON 文档，示例见 [examples/rules/default-rules.json](./examples/rules/default-rules.json)。

核心字段：

```json
{
  "error_spike": {
    "enabled": true,
    "window_minutes": 15,
    "min_events": 3,
    "baseline_multiplier": 2.0,
    "severity": "high"
  },
  "slow_request": {
    "enabled": true,
    "threshold_ms": 1200,
    "min_events": 2,
    "severity": "medium"
  }
}
```

支持的规则键：

- `error_spike`
- `slow_request`
- `status_code_anomaly`
- `duplicate_stack`
- `suspicious_client`

## 示例目录

- [examples/logs/](./examples/logs)
- [examples/rules/](./examples/rules)

## 测试

运行全部测试：

```bash
python -m unittest discover -s tests -t .
```

## 设计原则

- 优先标准库，减少部署摩擦
- 报告既要可自动处理，也要便于人阅读
- 规则保持简单、可审计、易扩展
- 对脏日志保持宽容，尽量提取结构化信息而不是直接失败

## 局限

- 当前规则是启发式分析，不替代完整 APM / SIEM
- 普通文本日志无法像结构化日志那样稳定提取延迟与状态码
- 超大文件默认一次性逐行处理，适合常见 CI/排障场景；如需 TB 级流水线可在此基础上继续扩展

## 许可证

本项目采用 MIT License，见 [LICENSE](./LICENSE)。

---

## English

Log Triage Kit is a local-first log triage and attribution CLI for developers, SREs, and solo builders. It reads nginx, app, JSONL, and plain-text logs, detects operational patterns with rules, and emits JSON or Markdown reports that fit CI pipelines and incident reviews.

### Highlights

- Local-first, no external service required
- Standard-library-first Python implementation
- Automatic format detection for mixed log sources
- Rule-driven detection for error spikes, slow requests, status anomalies, duplicate stacks, suspicious clients, and time-window summaries
- JSON output for automation and Markdown output for humans

### Install

```bash
python -m pip install .
```

### Basic Usage

```bash
log-triage-kit init-rules --output rules.json
log-triage-kit scan examples/logs --rules examples/rules/default-rules.json --format markdown
log-triage-kit summarize examples/logs --window 15m --format json
log-triage-kit explain report.json --format markdown
```

### Test

```bash
python -m unittest discover -s tests -t .
```

### License

MIT. See [LICENSE](./LICENSE).
