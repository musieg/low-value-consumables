# 低值易耗品使用管理系统 / Low-Value Consumables Management System

[中文](#中文) · [English](#english)

> ⚠️ **演示账号警告 / Demo-account warning**：首次启动会自动创建演示账号（见下文），密码是公开的演示密码。**正式使用前务必修改管理员密码、删除或改密演示员工账号，并清空演示数据。切勿以演示密码对外提供服务。**
> The demo password below is public. **Before any real use, change the admin password, remove or re-password the demo employee accounts, and clear the demo data. Never expose the service with the demo password.**

---

## 中文

面向部门—中心—班组三级组织的低值易耗品全流程管理：领用发放、周期管控、报损赔付、离职收缴、采购建议与消耗报表。单文件 Python 应用，零第三方依赖，数据存本地 SQLite，适合内网/自托管部署。

### 功能

- **组织与人员**：部门 > 中心 > 班组三级组织（有下级/人员时禁删）、人员档案与在职/待离职/已离职状态。
- **种类与库存**：自定义物资种类（编码、单位、参考价、默认周期天数、低库存阈值、消耗品/周转品）；采购入库、盘点调整、库存流水；库存预警（断货/紧急/预警/正常四档、预计可用天数、建议补货量，可导出 CSV）。
- **领用发放**：批量多行领用，单号自动生成（`LY-YYYYMMDD-XXXX`），自动扣库存、自动算周期到期日；完好归还回库存、损坏归还不回库存；可选领用审批。
- **周期管控与报损赔付**：报损日期 ≤ 周期到期日 → 个人补充（金额 = 数量 × 参考价，生成待赔付）；报损日期 > 到期日 → 公司补充（不产生个人赔付）；周期为 0 的消耗品按公司补充。管理员可覆写判定并记录原因；赔付跟踪与审核确认。
- **离职收缴**：在用物品未全部收缴时无法办结；一键收缴全部后方可办结，办结后锁定账号，可导出交接清单 CSV。
- **采购管理**：供应商、采购建议（公式每一项都展示：低库存缺口 + 未来 30 天到期在用量 + 近 30 天公司补充量 + 近 3 月月均消耗 − 当前库存）、订单审批、部分/全部收货入库。
- **报表与周期统计**：按日期/组织/种类/员工筛选的消耗报表；按周/月/季度/年统计领用、归还、报损与报损率、周期内/外损坏对比、到期分布。
- **导入导出**：组织/人员/种类/库存 CSV 模板与逐行校验导入（错误行报行号+原因，仅有效行入库）；各类报表 CSV 导出；JSON 完整备份/恢复；一键清空演示数据。
- **个人查询**：员工只看本人的在用物品、到期倒计时、待赔与历史，可自助报损，与他人数据隔离。
- **权限与审计**：自定义角色权限矩阵（组织/种类/人员/库存/领用/报损/离职/采购/报表/账号/导入导出/系统设置）；账号按全局/部门/中心/班组/仅本人划分数据范围；验证码登录、首次登录强制改密、密码强度校验、CSRF 防护、审计日志、全局搜索、待办中心、周期到期提醒。

### 技术栈

- Python 3 标准库（`http.server` + `sqlite3`），**无 pip 依赖**；全部逻辑在单个 `app.py`（图片资源内嵌于 `assets_data.py`）。
- SQLite 数据库，默认 `./data/lowvalue.db`，首次启动自动建表并写入演示种子数据。
- 前端为服务端渲染 HTML/CSS/JS，无构建步骤；图标与登录页配图以 base64 数据 URI 内嵌在 `assets_data.py` 中（便于文本分发），如需换图可删除对应条目并把同名图片文件放到 `app.py` 同目录。

### 运行

前置条件：Python 3（建议 3.9+），无需安装任何包。

```bash
python3 app.py --host 127.0.0.1 --port 18090
# 浏览器打开 http://127.0.0.1:18090
```

- `--host` / `--port`：监听地址与端口（默认 `127.0.0.1:8090`）。对外提供服务时建议只监听本机，再用 Nginx/Caddy 等反向代理并在代理层终止 TLS。
- 环境变量 `LOWVALUE_DATA_DIR`：数据库目录（默认 `./data`）；`LOWVALUE_BASE_PATH`：子路径前缀（如 `/consumables`，反代到子路径时设置）。
- 可选应用层 TLS：`python3 app.py --tls --cert cert.pem --key key.pem`。自签证书示例（仅测试）：`openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=example.com'`。

### 演示账号（首次启动自动创建）

| 账号 | 密码 | 说明 |
|---|---|---|
| `admin` | `Demo@2026` | 超级管理员，首次登录强制改密 |
| `demo1` | `Demo@2026` | 演示员工（个人查询） |
| `demo2` | `Demo@2026` | 演示员工（个人查询） |

演示数据（示例部门/中心/班组、示例员工、示例种类与领用/报损记录）可在「导入导出」页一键清空（保留 admin 账号与角色结构）。

### 截图

<!-- TODO: 在此添加截图，例如 docs/screenshot-dashboard.png -->
_截图待补充（placeholder）：仪表盘 / 领用发放 / 报损管理 / 采购建议。_

### 许可证

MIT，见 [LICENSE](LICENSE)。

---

## English

End-to-end management of low-value consumables for a three-level organisation (department → centre → team): issuance, service-cycle control, damage reporting and compensation, departure recovery, procurement suggestions, and consumption reports. A single-file Python app with zero third-party dependencies and a local SQLite database — built for intranet / self-hosted deployment.

### Features

- **Organisation & people**: three-level org tree (department > centre > team; deletion blocked while children or members exist), employee records with active / pending-departure / departed status.
- **Categories & inventory**: custom item categories (code, unit, reference price, default cycle days, low-stock threshold, consumable vs. returnable); stock-in, stocktake adjustments, stock ledger; stock warnings (out / urgent / warning / normal, estimated days of cover, suggested replenishment, CSV export).
- **Issuance**: multi-line batch issuance with auto-generated numbers (`LY-YYYYMMDD-XXXX`), automatic stock deduction and cycle-expiry calculation; intact returns go back to stock, damaged returns do not; optional issuance approval.
- **Cycle control & damage compensation**: damage reported on/before the cycle expiry date → employee pays (amount = qty × reference price, tracked as payable); after expiry → company covers it; zero-cycle consumables are company-covered. Admins can override the judgement with a recorded reason; payment tracking and review included.
- **Departure recovery**: a departure cannot be completed while items are still outstanding; one-click recovery of all items, then completion locks the account; handover checklist CSV export.
- **Procurement**: suppliers, purchase suggestions with every formula term shown (low-stock gap + items expiring within 30 days + company-covered damage in the last 30 days + 3-month average monthly consumption − current stock), order approval, partial/full goods receipt.
- **Reports & cycle analytics**: consumption reports filtered by date/org/category/employee; weekly/monthly/quarterly/yearly issuance, returns, damage and damage-rate stats, in-cycle vs. out-of-cycle damage, expiry distribution.
- **Import/export**: CSV templates and row-validated import for orgs/people/categories/stock (bad rows reported with line number and reason; only valid rows are stored); CSV exports; full JSON backup/restore; one-click demo-data wipe.
- **Personal view**: employees see only their own items, expiry countdowns, payables and history, and can self-report damage — isolated from everyone else's data.
- **Permissions & audit**: custom role/permission matrix; account data scopes (global / department / centre / team / self only); captcha login, forced password change on first login, password-strength checks, CSRF protection, audit log, global search, to-do centre, expiry reminders.

### Tech stack

- Python 3 standard library only (`http.server` + `sqlite3`) — **no pip dependencies**; all logic lives in one `app.py` (image assets embedded in `assets_data.py`).
- SQLite database at `./data/lowvalue.db` by default; tables and demo seed data are created automatically on first start.
- Server-rendered HTML/CSS/JS; no build step. Icons and the login artwork are embedded as base64 data URIs in `assets_data.py` (for text-only distribution); to use your own artwork, delete the entry there and place a same-named image file next to `app.py`.

### Run

Prerequisite: Python 3 (3.9+ recommended). Nothing to install.

```bash
python3 app.py --host 127.0.0.1 --port 18090
# open http://127.0.0.1:18090
```

- `--host` / `--port`: listen address and port (default `127.0.0.1:8090`). For real deployment, bind to localhost and put Nginx/Caddy in front, terminating TLS at the proxy.
- Environment: `LOWVALUE_DATA_DIR` sets the database directory (default `./data`); `LOWVALUE_BASE_PATH` sets a sub-path prefix (e.g. `/consumables`) when reverse-proxied under a sub-path.
- Optional app-level TLS: `python3 app.py --tls --cert cert.pem --key key.pem`. Self-signed example (testing only): `openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=example.com'`.

### Demo accounts (created automatically on first start)

| Account | Password | Notes |
|---|---|---|
| `admin` | `Demo@2026` | Super-admin; forced password change on first login |
| `demo1` | `Demo@2026` | Demo employee (personal view) |
| `demo2` | `Demo@2026` | Demo employee (personal view) |

Demo data (example departments/centres/teams, employees, categories, issuance/damage records) can be wiped in one click on the Import/Export page (the admin account and role structure are kept).

### Screenshots

<!-- TODO: add screenshots here, e.g. docs/screenshot-dashboard.png -->
_Screenshots placeholder: dashboard / issuance / damage management / procurement suggestions._

### License

MIT — see [LICENSE](LICENSE).
