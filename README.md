# 节点聚合订阅（FlClash / Mihomo 通用）

## 一键复制这三条订阅地址（内容完全一样，任选一条导入）

三条地址指向的都是同一个入口：本仓库根目录的 [`cloud-aggregate.yaml`](./cloud-aggregate.yaml)（`main` 分支），区别只在入口下载线路。入口中的全部真实节点由同一次提交里的 [`providers/`](./providers) 节点池提供，并通过 GitHub RAW 地址读取。

1. **最实时首选（GitHub 官方 RAW 直连，更新后立即生效，实测 ~0.8s）**
   ```text
   https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml
   ```

2. **加速首选（jsDelivr 官方 CDN，实测 ~0.7s）**
   ```text
   https://cdn.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml
   ```

3. **加速备用（jsDelivr Cloudflare 线路，实测 ~0.8s）**
   ```text
   https://testingcf.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml
   ```

## 这三条地址是怎么来的？以后自己去哪里找？

### 方法一：直接从本页 / 仓库主页复制
打开仓库主页：`https://github.com/jjh126uxx-dot/vpngate-jp-kr-home`，往下翻就能看到上面这段 README，直接复制。

### 方法二：在 GitHub 文件页手动点出 RAW 地址
1. 在仓库首页的文件列表里点击根目录文件 **`cloud-aggregate.yaml`**（注意别点成 `flclash-aggregate.yaml`，那是旧版转发模式）。
2. 点文件内容右上角的 **Raw** 按钮（或旁边的「Copy raw file URL」复制图标）。
3. 点 **Raw** 后浏览器地址栏里的链接，就是上面的第 1 条（`raw.githubusercontent.com` 原版地址）。
4. 想要加速版只需换前缀（中间路径 `用户名/仓库名/main/cloud-aggregate.yaml` 或 `@main` 规则不变）：
   - 原版前缀：`https://raw.githubusercontent.com/` + `jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`
   - jsDelivr 官方默认前缀：`https://cdn.jsdelivr.net/gh/` + `jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
   - jsDelivr Cloudflare 线路前缀：`https://testingcf.jsdelivr.net/gh/` + `jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`

## 使用与自动更新说明
- **三条原地址与 CDN 缓存**：入口和节点池在同一次原子提交中发布。真实节点统一从 RAW `providers/*.yaml` 获取，避免 CDN 旧入口携带旧节点。只有入口本身已经更新到“小入口 + 远程节点池”的新结构后，这个保护才会生效；仍在返回旧大内联文件的 CDN 不代表已修复。入口与远程节点池均每小时拉取更新，RAW 直连最实时；第 2、3 条保留给国内/备用下载线路，不需要换链接。
- **自动选择曾显示超时 / 国内测速**：自动池显式使用 `https://cp.cloudflare.com/generate_204`（标准 204 测速端点），不依赖设备默认的 gstatic；单次测速预算为 5 秒。自动候选池每 60 秒刷新一次，界面可读取核心已有的延迟记录，不必靠反复点闪电；只测自动候选，不会对全部手动节点做后台测速。自动选择只在当前分类的存活节点中选最低延迟，失效节点会在下一轮被替换。
- **测速慢 / 卡片亮灰色时钟怎么办**：左下角 `🕐` 时钟表示「排队中」。FlClash 客户端写死了全局 32 个并发车道，且切标签不会取消已排队的测速。不要在「全部节点 / 总控 / 美国」点整组 ⚡；先单点自动池或小分类测速。浏览器使用慢不能凭这一条测速延迟判断：它测的是代理到测速端点的握手耗时，不等于下载、视频或游戏带宽。
- **导入**：FlClash → 配置 → `+` → URL 导入，粘贴上面任意一条即可（三条内容一致，不用重复添加）。公开链接可直接分享给别人。
- **选节点（重要）**：实际出口由 `🧭 节点总控` 决定。用默认的「节点总控」模式时：直接在 `🧭 节点总控` 里点「🇯🇵 日本」即可切到日本（默认用该国自动优选）；若想用某个国家的具体节点，先进顶栏 `🇯🇵 日本` 选中该节点，再到 `🧭 节点总控` 里点 `🇯🇵 日本` 那张卡，出口就是刚选的那个节点（不要切到 `全部节点` 去选，除非你想用全部节点池）。点任何选择后，FlClash 客户端自身有写死的 0.6 秒点击防抖和 0.6 秒列表刷新，约 1 秒左右生效属客户端原生节奏。
- **分类规则**：各分类「自动选择」永远排第一、只测本分类节点（`tolerance: 0`，不固定钉死）；普通国家与住宅国家均亚太优先；住宅只在 `🏠` 组；无「其他地区」；所有源节点保留在同提交的节点池中。
- **国内直连与自动测速互不影响**：国内域名及国内 IP 在总控之前按 `GEOSITE,cn` / `GEOIP,CN` 直连，局域网也直连。某个自动节点失效或测速超时，只会影响应走代理的连接，不应把中国网站一起拖慢；不需要为了恢复国内网络去切换节点。
- **自动更新**：
  - 原始 46 个订阅在各自客户端里保持原有的 24 小时自动更新逻辑不变；
  - 云端通过 GitHub Actions 定时构建（每小时多次）+ 本机订阅更新联动推送，原子更新 `cloud-aggregate.yaml`、`providers/*.yaml` 和同代审计证据，并请求刷新 CDN；
  - 订阅这三条链接的客户端按 FlClash 自身的「自动更新订阅」周期拉取最新文件，也可手动点刷新立即更新。

## 仓库内其他文件说明（别混淆）
- `cloud-aggregate.yaml` + `providers/*.yaml`：**当前主推的全量聚合订阅**。三条地址不变，入口小文件只描述分类；真实节点完整保存在同提交节点池里，不遗漏。
- `flclash-aggregate.yaml`、`output/flclash-aggregate.yaml`：早期分发的两个完整聚合入口。现在与 `cloud-aggregate.yaml` 逐字相同，共用同一次提交的全部节点池、国家证据、自动选择和原子更新，不再单独生成旧版配置；日常仍推荐上面的三条主入口。
- `vpngate-jp-kr.yaml`：VPN Gate 日韩俄泰家宽小池子订阅（每小时更新，自带国内直连规则，仅二三十个家宽节点，适合单独轻量使用）。
