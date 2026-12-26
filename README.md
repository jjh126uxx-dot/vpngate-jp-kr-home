# 节点聚合订阅（FlClash / Mihomo 通用）

## 一键复制这三条订阅地址（内容完全一样，任选一条导入）

三条地址指向的都是同一个文件：本仓库根目录的 [`cloud-aggregate.yaml`](./cloud-aggregate.yaml)（`main` 分支），区别只在下载线路。

1. **国内加速首选（jsDelivr 官方默认 CDN，实时同步）**
   ```text
   https://cdn.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml
   ```

2. **国内加速备用（jsDelivr Cloudflare 线路，实时同步）**
   ```text
   https://testingcf.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml
   ```

3. **GitHub 官方源文件直连（RAW）**
   ```text
   https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml
   ```

## 这三条地址是怎么来的？以后自己去哪里找？

### 方法一：直接从本页 / 仓库主页复制
打开仓库主页：`https://github.com/jjh126uxx-dot/vpngate-jp-kr-home`，往下翻就能看到上面这段 README，直接复制。

### 方法二：在 GitHub 文件页手动点出 RAW 地址
1. 在仓库首页的文件列表里点击根目录文件 **`cloud-aggregate.yaml`**（注意别点成 `flclash-aggregate.yaml`，那是旧版转发模式）。
2. 点文件内容右上角的 **Raw** 按钮（或旁边的「Copy raw file URL」复制图标）。
3. 点 **Raw** 后浏览器地址栏里的链接，就是上面的第 3 条（`raw.githubusercontent.com` 原版地址）。
4. 想要加速版只需换前缀（中间路径 `用户名/仓库名/main/cloud-aggregate.yaml` 或 `@main` 规则不变）：
   - 原版前缀：`https://raw.githubusercontent.com/` + `jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`
   - Gcore 前缀：`https://gcore.jsdelivr.net/gh/` + `jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
   - Fastly 前缀：`https://fastly.jsdelivr.net/gh/` + `jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`

## 使用与自动更新说明
- **导入**：FlClash → 配置 → `+` → URL 导入，粘贴上面任意一条即可（三条内容一致，不用重复添加）。公开链接可直接分享给别人。
- **选节点**：出口统一走 `🧭 节点总控`。换国家就在 `🧭 节点总控` 里点国家卡（或 `🚀 自动选择` / `🏠 住宅`）。若要点某国里的具体节点，先在 `🧭 节点总控` 选中该国，再进该国分类点具体节点。首页国旗图标只是刷新出口 IP，不是选国家按钮。
- **分类规则**：各分类「自动选择」永远排第一、只测本分类节点（`tolerance: 0`，不固定钉死）；普通国家与住宅国家均亚太优先；住宅只在 `🏠` 组；无「其他地区」；所有源节点内嵌保留。
- **自动更新**：
  - 原始 46 个订阅在各自客户端里保持原有的 24 小时自动更新逻辑不变；
  - 云端通过 GitHub Actions 定时构建（每小时多次）+ 本机订阅更新联动推送，自动更新 `cloud-aggregate.yaml` 并刷新 CDN；
  - 订阅这三条链接的客户端按 FlClash 自身的「自动更新订阅」周期拉取最新文件，也可手动点刷新立即更新。

## 仓库内其他文件说明（别混淆）
- `cloud-aggregate.yaml`：**当前主推的全量内嵌聚合订阅**（本文三条链接都指它，节点全部直接内嵌）。
- `flclash-aggregate.yaml`：早期版在线 `proxy-providers` 转发订阅（不含内嵌私有源节点，旧版测速间隔）。不建议作为日常分享链接。
- `vpngate-jp-kr.yaml`：VPN Gate 日韩俄泰家宽小池子订阅（每小时更新，自带国内直连规则，仅二三十个家宽节点，适合单独轻量使用）。
