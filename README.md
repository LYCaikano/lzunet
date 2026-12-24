# LZU 校园网认证接口逆向（深澜 Srun Portal）

目标：`http://10.10.0.166/`（兰州大学，SRunCGIAuthIntfSvr V1.18，sysver 1.01.20260715）
逆向来源：`/static/themes/pro/js/Portal.js`（登录/注销逻辑）、`all.min.js`（md5/sha1 库）。

## 账号类型

门户"账号认证"页有两种账号，**走同一个接口**，仅用户名后缀不同：

| 账号类型 | 域后缀 | 登录用户名 |
|---|---|---|
| 校园网账号（页面标注 @lzu.edu.cn，实际域为 `ilzu`） | 空 | `用户名` |
| eLearning 账号（@study） | `@study` | `用户名@study` |

实测域后缀（rad_user_info 的 `domain` 字段）：账号认证登录后为 `@ilzu`；
无感知 MAC 认证会话为 `@maci`。页面上的"@lzu.edu.cn"只是显示标签。

（页面上的"统一认证"标签页是 CAS 单点登录 `/v1/srun_portal_sso`，需浏览器交互，不适合路由器脚本化；
两种账号均可通过本脚本的账号认证接口登录。）

## 接口一览

### 1. 查询在线状态（只读）
```
GET /cgi-bin/rad_user_info?callback=jQuery
```
在线返回 `error:"ok"` + 账号/IP/流量/在线设备等；未在线返回 `error:"not_online_error"`。

### 2. 获取 challenge（登录第一步，只读）
```
GET /cgi-bin/get_challenge?callback=jQuery&username={用户名}&ip=
```
返回 `challenge`（60 秒有效）和 `client_ip`（本机校园网 IP，后续参数以它为准）。

### 3. 登录
```
GET /cgi-bin/srun_portal?callback=jQuery&action=login
    &username={用户名}
    &password={MD5}{hmd5}
    &os=Linux&name=Linux&double_stack=0
    &chksum={sha1}
    &info={SRBX1}{...}
    &ac_id=2&ip={client_ip}&n=200&type=1
```
参数构造（顺序敏感）：
- `hmd5` = HMAC-MD5(key=challenge, msg=密码) 的 hex
- `info` = JSON `{"username":..,"password":..,"ip":..,"acid":"2","enc_ver":"srun_bx1"}`
  经 XXTEA 加密（key=challenge，标准 delta 0x9E3779B9，长度前缀附加在尾部）→
  base64（自定义字母表 `LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA`）→ 加前缀 `{SRBX1}`
- `chksum` = SHA1(`token+username + token+hmd5 + token+"2" + token+ip + token+"200" + token+"1" + token+info`)

成功：`{"error":"ok","suc_msg":...}`；已在线：`ip_already_online_error`。
验证码默认不启用（`/v2/srun_portal_captcha_image_info` 返回 `data:"0"`），脚本无需处理。

### 4. 注销（注意：必须用 DM 注销）

本校门户开启了 **MacAuth 无感知认证**（页面配置 `MacAuth:true`），普通注销接口
`GET /cgi-bin/srun_portal?action=logout&username=...&ip=...&ac_id=2` 虽然返回
`error:"ok"`，但会话会被无感知认证立刻重建（流量计数清零、add_time 刷新），
**实际踢不掉**。前端此时改走 DM 注销：

```
GET /cgi-bin/rad_user_dm?callback=jQuery
    &ip={在线IP}&username={裸用户名，不带域后缀}
    &time={unix秒}&unbind=1
    &sign=SHA1({time}{username}{ip}1{time})
```
`unbind=1` 同时解绑 MAC，注销后不会被自动重登。成功返回 `error:"ok"`。

## 使用

`lzunet.py`：纯 Python3 标准库实现。账号配置在脚本同目录的 `lzunet.conf.json`
（含密码，权限应为 600，已被 .gitignore 忽略；仓库附带样例 `lzunet.conf.example.json`，
复制改名后填账号即可。`username` 一律为裸用户名，不带域后缀）：

```json
{
  "primary":  {
    "username": "主账号",
    "password": "密码",
    "ifaces": {"primary": "end0", "backups": ["wlx90de802e5bcf"]}
  },
  "backups":  [
    {
      "username": "副账号1",
      "password": "密码",
      "ifaces": {"primary": "wlx90de802e5bcf", "backups": ["end0"]}
    }
  ],
  "ifaces":   {"primary": "end0", "backups": ["wlx90de802e5bcf"]},
  "domain":   "",
  "ac_id":    "2",
  "auth_url": "http://10.10.0.166"
}
```

`primary` 必填，`backups` 可为空数组；`domain/ac_id/auth_url` 可省略（默认
校园网域空、ac_id=2、http://10.10.0.166）。

**网口绑定配置（可选，主/备多网口，向后兼容）**：

- 新结构：顶层和 `primary`/每个 `backups` 账号对象内都可写
  `"ifaces": {"primary": "主网口", "backups": ["备用1", "备用2"]}`。
- 旧结构兼容：顶层或账号内仍可写 `"iface": "网口名"`，视为只有主网口、无备用；
  同一层级同时存在 `iface` 和 `ifaces` 时，若 `ifaces` 有有效值则优先使用 `ifaces`
  （旧字段被忽略并在下次保存时规范化为 `ifaces`）。
- 空字符串、`null`、缺失、空列表都视为未配置。网口名需合法（最长 15 字节，不含空白/`/`/NUL）。
- 回退列表：`primary` 在前，`backups` 按数组顺序在后，自动去重、过滤空值；
  未配置任何网口时回退列表为"默认路由（不绑定）"。
- **账号级覆盖规则**：只要某账号解析出至少一个有效网口，就**完全使用该账号自己的
  主/备列表，不继承全局备用**；该账号未配置（或全为空）时才继承全局 `ifaces`。
- 优先级：**命令行 `--iface` > 账号级 `ifaces`/旧 `iface` > 全局 `ifaces`/旧 `iface` > 默认路由**。
- 命令行 `--iface <网口>`：严格只用该网口，**不自动回退**到配置中的其他候选网口。
- 命令行 `--iface -`（也支持 `--iface default` / `none` / `clear` / `off` / `unbind`）：
  临时强制不绑定，严格只用默认路由，不探测/回退配置候选。
- 典型场景：副账号配置主网口 `wlx90de802e5bcf`、备用 `end0`；`switch` 到副账号时
  WiFi 网卡不在/不可用会自动跳过 `wlx...`，回退用 `end0` 登录并核实。

```sh
python3 lzunet.py [--iface IFACE] login             # 登录：主账号优先，任何失败随机尝试全部副账号
python3 lzunet.py [--iface IFACE] logout            # 注销（DM + unbind=1）
python3 lzunet.py [--iface IFACE] status            # 查在线状态
python3 lzunet.py [--iface IFACE] list              # 列出已保存账号（密码打码），标注当前在线账号及有效网口顺序
python3 lzunet.py [--iface IFACE] switch <用户名>    # 把副账号提升为主账号（裸用户名，不带后缀）
python3 lzunet.py [--iface IFACE] relogin <秒>       # 注销当前账号，等待指定秒数后重新登录同一账号

# 查看网口配置及当前有效回退顺序（修改后原子保存 lzunet.conf.json，权限保持 600）
python3 lzunet.py iface                             # 查看全局与所有账号主备网口及有效回退顺序
python3 lzunet.py iface --list                      # 同上
python3 lzunet.py iface <用户名>                     # 查看该账号主备配置与有效回退顺序
python3 lzunet.py iface --global                    # 查看全局主备配置与有效回退顺序

# 账号级网口增删改（--global 同样支持以下 --primary/--backup/--remove/--clear）
python3 lzunet.py iface <用户名> end0               # 快捷设置主网口（保留已有备用并自动去重）
python3 lzunet.py iface <用户名> -                  # 清除该账号全部网口配置（- / -- / default / none / clear）
python3 lzunet.py iface <用户名> --primary end0     # 设置主网口（保留已有备用并去重）
python3 lzunet.py iface <用户名> --primary -        # 只清除主网口（保留备用）
python3 lzunet.py iface <用户名> --backup wlx90de802e5bcf  # 追加备用网口（自动去重）
python3 lzunet.py iface <用户名> --backup -         # 清除全部备用网口
python3 lzunet.py iface <用户名> --remove end0      # 从主/备中移除指定网口
python3 lzunet.py iface <用户名> --clear            # 清除该账号全部网口配置

# 全局默认网口
python3 lzunet.py iface --global end0               # 快捷设置全局主网口（保留全局备用）
python3 lzunet.py iface --global --primary end0
python3 lzunet.py iface --global --backup wlx90de802e5bcf
python3 lzunet.py iface --global --backup -
python3 lzunet.py iface --global --remove wlx90de802e5bcf
python3 lzunet.py iface --global --clear
python3 lzunet.py iface --global -                  # 清除全局全部网口配置
```

`--iface` 可放在命令前或命令后（也支持 `--iface=end0` 写法）；它只影响本次命令，
不会修改配置文件。`iface <用户名> <网口>` / `iface --global <网口>` 是设置主网口的
快捷方式：会保留原有备用网口并把新主网口从备用列表中移除（避免重复）；传 `-` 等清除
写法则清除该层级全部主/备配置（之前版本语义）。`switch` 提升主账号时，账号级
`ifaces` 会随账号对象一起保留/迁移，配置中其他字段和网口设置不会被丢弃。

**网口选择、健康检测与回退语义**：

- 使用前检测 Linux 网口可用性：`/sys/class/net/<iface>` 是否存在、`flags` 是否 UP、
  `operstate` 是否 UP/unknown、`carrier` 是否为 0（无连接）；缺少 sysfs 时用
  `socket.if_nametoindex` 兜底。不存在/非 UP/无 carrier 的网口直接跳过并在有备用时回退。
- 所有门户 HTTP 请求（`get_challenge`、`srun_portal`、`rad_user_info`、`rad_user_dm`）
  都通过自定义 `HTTPConnection`/`HTTPSConnection`，在 `socket.connect()` 之前调用
  `setsockopt(SOL_SOCKET, SO_BINDTODEVICE, iface)`。**显式指定网口**绑定失败直接报错，
  不会静默退回默认路由。
- 账号内回退触发条件：网口不存在/不可用（健康检测失败）、`SO_BINDTODEVICE` 绑定失败、
  socket/连接/超时/DNS 等网络层失败，按候选顺序尝试下一个备用网口。
- **不触发账号内网口回退**：portal 明确返回的账号认证/业务错误（如密码错误、设备数
  达上限、`ip_already_online_error` 等 JSON 错误），以及 challenge/登录返回的业务失败，
  这些按原逻辑判定该账号失败，直接进入下一个账号（或 switch 回退旧主账号），不会用
  同一账号换网口重复尝试。
- `login`：每个账号按自己的候选列表（主→备）依次尝试；某账号所有候选均不可用/网络
  失败才尝试下一个账号；任一账号成功即停。`--iface` 覆盖时每个账号都严格只用指定网口
  （或统一不绑定），账号级/全局候选列表不再生效。
- `switch`：注销旧主账号阶段先选定旧账号的可用候选（有在线会话则选其所在候选；无在线
  会话时必须所有候选均可用且明确离线，否则中止，避免把不可用/查询失败误判为已离线），
  之后注销/离线轮询全程锁定该网口，网络失败直接中止且不改配置。目标账号登录按目标账号
  候选主备回退（如 WiFi 不在自动用 `end0`），登录成功后在所选网口核实身份并按该网口
  展示 `status`；目标认证失败不换网口重试，按原逻辑回退原主账号（原主账号同样按候选
  回退）。其余副账号兜底也分别按各自候选回退。
- `relogin`：确认当前在线账号及实际所在网口后，注销、离线轮询、等待期间的重建检查、
  重新登录、身份核实和最终 `status` 全程锁定该网口；中途网口不可用/网络失败直接中止
  （不误判离线、不切到别网口重登），保证旧会话清理安全。
- `status` / `logout` / `list`：未显式 `--iface` 时按全局候选及各账号候选顺序探测
  可用网口（自动跳过不可用网口，不崩溃），优先返回匹配本地在线账号的结果；都未匹配时
  依次回退首个在线未知账号、明确离线结果、请求失败结果。指定 `--iface` 时严格只用该
  网口，不探测其他候选。
- 需要 Linux 且具备绑定权限：通常需 **root** 或 `CAP_NET_RAW` 能力。
- 网口必须存在且 UP，并且存在能通过该网口到达门户/目标的路由。`SO_BINDTODEVICE` 只是
  限制套接字出接口，**不会替代路由配置**；多出口场景下仍需配合策略路由/默认路由，
  接口 DOWN、无路由或目标不可达时连接会失败并报错/触发候选回退。

**故障转移（login）**：主账号登录失败（密码错、在线设备数达上限等任何原因）→
随机顺序尝试全部副账号，任一成功即停；不改动主副配置。

**切换主账号（switch）**：严格**先注销后登录**——

1. DM 注销当前会话（`unbind=1`）并轮询 `rad_user_info` 确认真离线；若被
   MacAuth 无感知认证毫秒级拉回则重试注销（≤3 次），仍在线则中止切换、不碰登录
   （杜绝旧会话没退干净就登新账号导致的上游串号/回退失败）。
2. 登录目标账号（`ip_already_online_error` 此时算失败），并核实在线身份确为目标账号；
   成功则原子重写 `lzunet.conf.json`：目标升为主账号，原主账号转为副账号。
3. 目标登录失败 → 自动回退原主账号（配置不变）。
4. 回退也失败 → 随机尝试其余备用账号保住在线（**不设为主账号**）。

**刷新会话（relogin）**：主动刷新校园网会话，用于恢复长期连接被拉低的 QoS 等级。
`relogin <秒>` 先确认当前在线账号（主/副账号均可）及其实际所在可用网口，再按
**switch 同款彻底注销路径**（DM `unbind=1` + 轮询确认离线，被 MacAuth 无感知认证
拉回则重试 ≤3 次）注销；确认离线后等待指定秒数，最后在**同一锁定网口**上严格登录并
核实在线身份仍为原账号。等待期间若会话被无感知认证重建，会再次彻底注销并重新等待
（最多 3 轮）；若等待后状态查询网络失败则中止且不登录。当前离线时不做任何操作；在线
账号不在配置中时只报错、不注销（避免无法恢复）。主副配置不会改动。

部署到路由时 `lzunet.py` 与 `lzunet.conf.json` 必须放同一目录。

OpenWrt 软路由：`opkg install python3`（x86 软路由直接可用），把两个文件放到
`/etc/`（或 `/opt/lzunet/`），再配 cron 保活，例如每 5 分钟检测、掉线自动重登
（网口绑定可直接在配置中设置，cron 命令无需加 `--iface`）：

```cron
*/5 * * * * /usr/bin/python3 /etc/lzunet.py status | grep -q 未在线 && /usr/bin/python3 /etc/lzunet.py login
```

## 自助服务平台（login.lzu.edu.cn:8800）

深澜自助服务系统（Yii/PHP，v5.2.4）。网页登录 `/login` 有验证码，**免验证码 SSO 通道**
（逆向自 Portal.js `toSelfService`）：

```
GET https://login.lzu.edu.cn:8800/site/sso?data={std_base64("zh-CN:用户名:md5(密码)")}
→ 302 到 /home，Set-Cookie: PHPSESSID_8800（后续请求带 cookie 即可）
```

主要接口（只读 GET 可直接用；写操作均为 POST 且需 `_csrf-8800` token，
取自任意页面的 `<meta name="csrf-token">`）：

| 路径 | 方法 | 功能 |
|---|---|---|
| /home | GET | 用户信息（姓名/状态/钱包）+ 在线设备表（含 rad_online_id、产品名） |
| /home/delete?id={rad_online_id}&user_mac={mac} | POST | 指定会话下线 |
| /home/manual-open | POST | 手动开通（返回 JSON {success,message}） |
| /user/mac-auth | GET | 无感知认证 MAC 绑定列表 |
| /user/mac-auth | POST | 增加 MAC 绑定 / 编辑备注（表单字段见页面） |
| /user/delete-mac-auth?mac={mac} | POST | 解绑无感知 MAC |
| /user/lock-mac?mac={mac}&device= | POST | 锁定绑定 |
| /user/open | GET | 无感知认证总开关切换 |
| /log/detail | GET | 上网明细（上线/下线时间、MAC、IP、流量、时长），支持 CSV/TEXT/EXCEL 导出 |
| /site/logout | POST | 退出自助服务 |

`lzuself.py` 为只读查询实现：`python3 lzuself.py [--iface IFACE] [user|online|mac|log [N]]`。
可选 `--iface` 同样通过 `SO_BINDTODEVICE` 绑定其 HTTPS 请求（`-`/`default`/`none` 表示不绑定，
指定网口时严格只用该网口、不回退）；该脚本没有配置文件，临时指定网口即可
（例如 `python3 lzuself.py --iface end0 online`）。

## 账号在线数配额（实测）

- 普通上网账号：**3** 个并发会话；eLearning（@study）：**1** 个；合计 4。
- 按**接入位置（NAS）**映射域和产品，与账号后缀无关：账号认证会话 宿舍区→`@ilzu`/学生校园(id=9)、
  办公区→`@office`/学生办公(id=12)；MAC 无感知会话则对应 `@maci`（宿舍）/`@maco`（办公）。
- 办公区用普通账号登录**仍占用普通账号的 3 个名额**（产品变成"学生办公"，但配额按账号类型算）。

## 验证记录（2026-09-05）

- 假账号完整登录请求 → 服务器返回 `E2531: User not found`（账号级错误），
  证明 chksum/info 解密校验全部通过，协议实现正确。
- 真实账号端到端实测通过：`rad_user_dm` 注销 → `not_online_error`（不再被
  无感知认证拉回）→ 账号登录 → `E0000: Login is successful` → 恢复在线。
- 注意：`srun_portal?action=logout` 返回 ok 但无效（MacAuth 秒级重连），
  必须用 `rad_user_dm` + `unbind=1`。
