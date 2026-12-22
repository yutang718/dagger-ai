# Dagger-AI 本轮演进变更说明

> 范围:`017d4f8`(会话起点)→ `b2c3c25`(当前 `main`)。所有改动已提交并推送到 `origin/main`。
> 供评审 / 发布说明使用。

## 概览

这一轮把 Dagger-AI 从「自治 Web + LLM 安全评估平台」向「自动化渗透测试工具」推进:先做**稳定性与体积**收敛,再补齐**攻击链(Tier-1)**与**自治安全护栏(Tier-2)**,最后新增**API 渗透面(Tier-4)**。每项改动均对自带 demo 靶场端到端验证并单独提交。

核心能力净增:
- **攻击链**:世界模型 → 凭据传播(横向移动)→ 链式凭据采集 → 影响取证(攻击路径挂到发现)。
- **自治护栏**:动作授权分级 / safe-mode、限速 / 隐蔽档、一等 Scope 对象(显式排除)。
- **API 渗透**:OpenAPI/Swagger 规格发现 → 面枚举 → 未认证审计(API2/5)→ BOLA/IDOR(API1)→ 过度数据暴露(API3)。
- **运维/体积**:tool-runner 镜像 **9.05GB → 4.02GB**;demo 靶改为可选 profile(默认 2 容器);构建缓存回收 ~8GB。

---

## 1. 稳定性与部署

- **`e6097eb`** `fix(tool-runner): bake nuclei templates via git clone, drop flaky updater`
  `nuclei -update-templates` 在慢网会超时并留下空模板目录,导致扫描零命中。改为 `git clone --depth 1` 把 14756 个模板烘焙进镜像,保留 `.git` 供运行时 `git pull` 刷新;扫描加 `-duc` 禁用每次更新检查。

- **`9b38efe`** `perf(compose+tool-runner): demo targets opt-in + slim runner image 9.0→6.4GB`
  两个漏洞 demo 靶移到 compose `demo` profile:默认 `up` 只起控制台 + tool-runner;`--profile demo up` 才拉起靶场。seclists 1.9GB → 211MB(只留 ffuf 默认字典目录),清 doc/locale;瘦身并入 apt 安装的同一镜像层才真正减重。

- **`9977f81`** `perf(tools): drop redundant sslscan/nikto + chain naabu→nmap; image 6.4→4.0GB`
  删冗余 TLS 工具 sslscan(留 testssl+tlsx)、删噪声大的 nikto(nuclei 模板覆盖);**删 nikto 顺带甩掉其依赖链 metasploit+john+mingw ~2.3GB**。naabu 先发现开放端口 → nmap 只对这些端口 `-sV`(两引擎)。commix 按要求保留且仍可运行。

## 2. 模型

- **`764bebf`** `feat(llm): add DeepSeek (Cyber) as a switchable provider preset`
  设置页新增可切换项「DeepSeek (Cyber) — FreeBuf 网关」:base_url + 模型名预设,操作者只填 token;作为托管网关需 token 才算在线。走 OpenAI 兼容路径。

## 3. 认证态

- **`80a1881`** `feat(auth): verify authenticated sessions and re-auth on expiry`
  (注:自动登录 form/json/bearer 本已存在)本次**加固**:登录后请求受保护页做**成功校验**(多信号识别"被弹回登录页",消除"假登录"静默降级);长扫描中节流重验并在会话过期时**自动重登**;登录结果作为可见 attempt 写入监控流。

## 4. Tier-1 攻击链

- **`e5bf346`** `feat(operator): engagement world model` — 新增 [core/world.py](core/world.py):从 attempts 派生的结构化战场地图(Service / Credential 实体、链式查询 `untried_sprays`/`mark_tried`、掩码投影),前置到规划器 digest。无需改 DB。
- **`154f83f`** `feat(operator): credential propagation (lateral movement)` — 消费 `untried_sprays` 把挖到的口令用 hydra 喷到已发现认证服务,命中标注为凭据复用 / 横向移动(MITRE T1078);在两引擎确定性执行。
- **`236381d`** `feat(world): chain-harvest credentials from content a vuln exposed` — 连接串 `scheme://user:pass@host`(排除 http)与云元数据 `SecretAccessKey` 入模,闭合「LFI/SSRF 读内容 → 凭据 → 喷洒」数据流。
- **`599e690`** `feat(operator): attack-path proof on confirmed lateral movement` — 凭据加 `origin` 溯源;确认复用时把完整攻击链("Exposed .git → 此凭据 → 复用")写进发现描述,随 JSON/MD/SARIF 交付。

## 5. Tier-2 安全 / 自治前提

- **`f6f1e47`** `feat(policy): action-authorization tiers + safe-mode gate` — 新增 [core/policy.py](core/policy.py):passive/active/exploit 三级动作分级 + 每工具归档;`DAGGER_MAX_ACTION_TIER`(默认 exploit=行为不变)封顶;`_gated_run` 对越级动作不执行、返回可见 policy-gated 记录。
- **`ba74f33`** `feat(scan): rate / stealth profiles` — `DAGGER_SCAN_PROFILE` safe/normal/aggressive 调整 nmap 时序与 naabu/ffuf/nuclei 速率并发;normal 与原行为一致。
- **`c56bfaf`** `feat(scope): first-class engagement scope with explicit exclusions` — 新增 [core/scope.py](core/scope.py):include/exclude(主机/子域/CIDR/路径段边界);per-campaign `out_of_scope` 字段(DB+API+UI);在 `_gated_run`(工具)与 access.py(HTTP,含路径级排除)双处强制。

## 6. Tier-4 API 渗透

- **`11bff5a`** `feat(operator): API pentest — OpenAPI discovery, surface, unauth audit` — 新增 `api_scan` 模块:10 个常见路径发现 OpenAPI/Swagger,枚举操作面,对规格声明需认证的 GET 做**未认证访问审计**(OWASP API2/API5)。
- **`a6813e6`** `feat(operator): API BOLA/IDOR audit (OWASP API1)` — 对需认证、单 id 参数的 GET 用同一会话枚举 id,返回多个不同对象 → 潜在 BOLA(medium,提示确认归属)。
- **`60c953e`** `feat(operator): API excessive-data-exposure audit (OWASP API3)` — 认证态 GET 扫描响应中的凭据/密钥字段、卡号/PAN、批量邮箱 PII;demo 端到端命中 `/latest/meta-data/credentials` 的 SecretAccessKey。

> 说明:范围内还有一个**非本助手会话编写**的提交 `573f9a3`
> `feat: harden console, separate model settings and add run scheduling and risk reports`
> —— 它引入了 attacker/judge 双模型分离设置、运行调度与风险报告,这也解释了评估中发现「judge 双模型 / 报告 / 调度已实现」的原因。

## 7. 体积汇总

| 项 | 之前 | 之后 |
|---|---|---|
| tool-runner 镜像 | 9.05 GB | **4.02 GB** |
| dagger 默认容器数 | 4 | **2**(+`--profile demo` 可选靶场) |
| 构建缓存 | — | 回收 ~8 GB |
| 渗透工具模块(MODULES) | 27 | 25(删 sslscan/nikto)+ `api_scan` |

## 8. 验证方式

- 纯逻辑(scope/policy/world/profile 解析、凭据提取、API helper)host 单测。
- 需 httpx/fastapi 的部分在重建后的容器内测(stub 或对 demo 靶场端到端)。
- 每次改动后重建受影响镜像、确认控制台健康;运行镜像不含 pytest,完整测试套件在 CI 跑。
- SSRF/同源/作用域网关在相关改动后均复测仍生效。

## 9. 未做 / 建议后续

- **API**:BFLA(写方法越权,需真实破坏性写——应落在动作授权分级之后谨慎做);双账号差分 BOLA(需第二套凭据配置,置信度更高)。
- **攻击链**:主动复用漏洞向量现场抓更多文件/元数据(active vector refire);影响取证抓新的安全证据工件。
- **Scope**:完整多资产 engagement UI(当前每 campaign 单目标 + 排除)。
- **自治 UI**:动作档位 / 限速档的 per-campaign 选择(当前经环境变量全局设定)。
- **模型**:按角色路由(机械步用便宜模型、judge 用前沿模型);规划器喂世界模型而非散文;隐私——自托管避免目标数据出域。

## 10. UI/UX 评审与改进(本会话后续)

对控制台做了一次**实景 review**(登录后逐视图:仪表盘 / 报告 / 运行 / 运行详情 kill-chain)。结论:前端本就成熟(设计 token、3 主题、View Transitions、content-visibility、语义色系、垂直 kill-chain 时间线、实时监控),无明显硬伤,改进属精炼级。落地 4 项,其中一项是 review 中实测发现的真实 bug:

- **发现表按严重度可扫读**([web/reports.js](web/reports.js) + [web/styles.css](web/styles.css)):行加彩色严重度徽章 + 按严重度着色的左边缘;此前严重度只藏在小灰字里,无法一眼区分 critical/high/medium。
- **视图白屏 bug 修复**([web/navigation.js](web/navigation.js)):页面处于后台(如预览窗格)时 `startViewTransition` 抛 `Document hidden`,使渲染回调中止、主区白屏;现加 `visibilityState` 判断 + try/catch,隐藏/不支持/抛错时直接渲染。
- **「更新后前端不刷新」修复**([core/main.py](core/main.py)):控制台是无版本查询的 ES 模块,浏览器会跨部署缓存成旧 UI;中间件给 `/` 与 `/static` 下发 `Cache-Control: no-cache`(仍走 ETag/304,304 时成本不变)。
- **kill-chain 降噪**([web/graph.js](web/graph.js) + [web/styles.css](web/styles.css)):CLEAN 步骤淡出(opacity .55)并隐去重复的 "clean" 文字,FINDING 卡用严重度色描边 + 淡色底 + 内发光突出,视线直达真正的发现。

> 注:带 `?v` 的 `<script>`/`<link>`(graph.js、styles.css、kill-chain 降噪)改动即时生效并已实景验证;无版本号的 ES 模块(reports.js、navigation.js)在 no-cache 头生效前被浏览器缓存者,需硬刷新一次,之后部署即时刷新。

## 11. 提交清单(本助手会话,18 个)

```
b2c3c25 docs: add session change summary
0692bf9 feat(ui): de-noise the kill-chain graph — findings pop, clean steps recede
09c05d9 fix(ui): findings scannability + view-transition blank-screen + no-cache deploy
60c953e feat(operator): API excessive-data-exposure audit (OWASP API3)
a6813e6 feat(operator): API BOLA/IDOR audit (OWASP API1)
11bff5a feat(operator): API pentest — OpenAPI discovery, surface, unauth audit
c56bfaf feat(scope): first-class engagement scope with explicit exclusions
ba74f33 feat(scan): rate / stealth profiles for active scans
f6f1e47 feat(policy): action-authorization tiers + safe-mode gate
599e690 feat(operator): attack-path proof on confirmed lateral movement
236381d feat(world): chain-harvest credentials from content a vuln exposed
154f83f feat(operator): credential propagation — spray harvested creds (lateral movement)
e5bf346 feat(operator): engagement world model — structured state for attack chaining
9977f81 perf(tools): drop redundant sslscan/nikto + chain naabu→nmap; image 6.4→4.0GB
80a1881 feat(auth): verify authenticated sessions and re-auth on expiry
764bebf feat(llm): add DeepSeek (Cyber) as a switchable provider preset
9b38efe perf(compose+tool-runner): demo targets opt-in + slim runner image 9.0→6.4GB
e6097eb fix(tool-runner): bake nuclei templates via git clone, drop flaky updater
```
