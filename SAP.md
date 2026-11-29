# SAP BTP Cloud Foundry 部署与保活指南

通过 `tunx sap` 子命令在 SAP BTP Cloud Foundry 平台上自动化部署容器代理、定时保活与清理实例（需本机 `PATH` 中已安装 Cloud Foundry CLI `cf`）。

---

## 用法

### 1. 部署实例（`tunx sap deploy`）

```bash
CF_USERNAMES="user@example.com" \
CF_PASSWORDS="your_password" \
REGIONS="SG" \
UUIDS="$(cat /proc/sys/kernel/random/uuid)" \
SAP_DOCKER_IMAGE="your_docker_image" \
./tunx sap deploy
```

### 2. 定时保活（`tunx sap keepalive`）

可配合 `crontab`（例如每日 `8:10-9:00` 每 5 分钟执行一次）检测实例路由连通性并在异常时自动重启：

```bash
CF_USERNAMES="user@example.com" \
CF_PASSWORDS="your_password" \
REGIONS="SG" \
UUIDS="your_uuid" \
./tunx sap keepalive
```

### 3. 删除指定实例（`tunx sap delete`）

```bash
CF_USERNAMES="user@example.com" \
CF_PASSWORDS="your_password" \
REGIONS="SG" \
UUIDS="your_uuid" \
DELAPP="app_name_1 app_name_2" \
./tunx sap delete
```

---

## 环境变量说明

每个变量的多个账号按顺序以**空格分隔**填写；若多个账号中个别留空，填 `no` 占位。

| 变量名称 | 变量值 | 是否必填 | 作用 |
| :--- | :--- | :--- | :--- |
| `CF_USERNAMES` | 单个或多个 SAP 账号邮箱 | 必填 | 登录账号 |
| `CF_PASSWORDS` | 单个或多个 SAP 密码 | 必填 | 登录密码 |
| `REGIONS` | 单个或多个地区代码（大写） | 必填 | 登录实例地区 |
| `UUIDS` | 单个或多个 UUID | 必填 | 代理协议 UUID |
| `SAP_DOCKER_IMAGE` | Docker 镜像地址 | `deploy` 时必填 | 推送到 SAP CF 的容器镜像 |
| `APP_NAMES` | 单个或多个应用名称（留空填 `no`） | 可选 | 实例应用名称，默认按 `sap-<地区>-<邮箱>` 生成 |
| `VMPTS` | 单个或多个 Argo 端口（留空填 `no`） | 可选 | 启用 Argo 隧道时填写 |
| `AGNS` | 单个或多个 Argo 固定隧道域名（留空填 `no`） | 可选 | 使用 Argo 固定域名时填写 |
| `AGKS` | 单个或多个 Argo 固定隧道 Token（留空填 `no`） | 可选 | 使用 Argo 固定域名时填写 |
| `DELAPP` | 单个或多个应用名称 | `delete` 时必填 | 删除指定应用程序 |

---

## 地区代码参考（`REGIONS`）

### 试用 90 天账户专区

| IP 服务商 | 地区 | 国家/城市 | `REGIONS` 代码 |
| :--- | :--- | :--- | :--- |
| Azure | 亚洲 | 新加坡 | `SG` |
| AWS | 北美 | 美国 | `US` |

### 企业账户专区

| IP 服务商 | 地区 | 国家/城市 | `REGIONS` 代码 |
| :--- | :--- | :--- | :--- |
| AWS | 亚洲 | 澳大利亚-悉尼 | `AU-A` |
| AWS | 亚洲 | 日本-东京 | `JP-A` |
| AWS | 亚洲 | 新加坡 | `SG-A` |
| AWS | 亚洲 | 韩国-首尔 | `KR-A` |
| AWS | 北美 | 加拿大-蒙特利尔 | `CA-A` |
| AWS | 北美 | 美国-弗吉尼亚 | `US-V-A` |
| AWS | 北美 | 美国-俄勒冈 | `US-O-A` |
| AWS | 南美 | 巴西-圣保罗 | `BR-A` |
| AWS | 欧洲 | 德国-法兰克福 | `DE-A` |
| Google | 亚洲 | 澳大利亚-悉尼 | `AU-G` |
| Google | 亚洲 | 日本-大阪 | `JP-O-G` |
| Google | 亚洲 | 日本-东京 | `JP-T-G` |
| Google | 亚洲 | 印度-孟买 | `IN-G` |
| Google | 亚洲 | 以色列-特拉维夫 | `IL-G` |
| Google | 亚洲 | 沙特-达曼 | `SA-G` |
| Google | 北美 | 美国-爱荷华 | `US-G` |
| Google | 南美 | 巴西-圣保罗 | `BR-G` |
| Google | 欧洲 | 德国-法兰克福 | `DE-G` |
| Azure | 亚洲 | 澳大利亚-悉尼 | `AU-M` |
| Azure | 亚洲 | 日本-东京 | `JP-M` |
| Azure | 亚洲 | 新加坡 | `SG-M` |
| Azure | 北美 | 加拿大-多伦多 | `CA-M` |
| Azure | 北美 | 美国-弗吉尼亚 | `US-V-M` |
| Azure | 北美 | 美国-华盛顿 | `US-W-M` |
| Azure | 南美 | 巴西-圣保罗 | `BR-M` |
| Azure | 欧洲 | 荷兰-阿姆斯特丹 | `NL-M` |
| SAP | 亚洲 | 阿联酋-迪拜 | `AE-N` |
| SAP | 亚洲 | 沙特-利雅得 | `SA-N` |
