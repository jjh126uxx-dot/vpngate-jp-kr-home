# FlClash 节点聚合

这个仓库在保留原有 VPN Gate 每小时更新的同时，生成按国家分类的 FlClash/Mihomo 聚合订阅。

## 导入地址（已更新，请以全量内嵌聚合为准）

**当前主推（全量节点内嵌，含私有源自内嵌节点、零漏节点、无后台乱跳的自动选择）：**
- 最实时首选（RAW 直连）：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`
- 国内加速首选 jsDelivr（官方 CDN）：`https://cdn.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
- 备用加速（jsDelivr Cloudflare 线路）：`https://testingcf.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
- GitHub RAW 直连：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`

以下两个为早期版本，保留兼容，不建议作为日常分享链接：
- 旧版在线 provider 聚合（不内嵌私有源节点）：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/flclash-aggregate.yaml`
- 扁平快照：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/output/flclash-aggregate.yaml`

## 分组

- `🧭 节点总控` 是规则出口，`MATCH` 已指向这里
- `🚀 自动选择` 是普通节点的延迟测速组
- `🌍 全部节点` 可以手动选择自动组或具体节点
- `🏠 住宅` 第一项为住宅全局低延迟自动选择，其后是各住宅国家和具体节点
- 每个住宅国家第一项也是本国的低延迟自动选择，其后才是具体节点
- 住宅国家同样按台灣、香港、日本等亚太优先顺序排列
- 普通国家按中国大陆、台灣、香港、澳门、日本、韩国等亚太顺序开始，随后是欧洲、美洲、中东和非洲
- 每个普通国家入口内部第一项是 `自动选择`，仅对该国的 `[CC]` 节点测速并选择低延迟节点，其后可手动选择具体节点
- 所有普通国家、住宅总分类、住宅国家的自动选择都固定在第一项，只测本分类内的节点
- 所有自动选择均为 `url-test`，`tolerance: 0`（无容差），不固定钉死，只测本分类成员并选用当前测得的最低延迟节点（`cloud-aggregate.yaml` 已优化为无后台测速风暴模式，不会自动乱跳）
- 分类目录包含 250 个国家/地区，实际只显示当前有节点的国家/地区
- 不生成 `🌐 其他地区`。无法确定国家的节点单独记录在状态中，不放入错误国家组

节点名称、旗帜和完整国家名优先；名称不含国家时，使用服务器 IP、域名解析和 GeoLite2 Country，本地 GeoIP 无结果时补充 ipwho.is 查询。VPN Gate 官方 `CountryShort` 体现在 `JP-家宽-*`、`KR-家宽-*` 等前缀中。`SS-007` 等协议名不会识别为南苏丹。

## 更新流程

- 本机原订阅的自动更新开关和 24 小时周期保持不变
- 每个原始源和每个公开分类源都有独立 HTTP provider，周期均为 86400 秒
- 原始 HTTP provider 继续直接请求原订阅链接，更新逻辑没有改成仓库静态文件
- GitHub Actions 每 6 小时重新抓取公开源、识别国家并更新 `classified-providers/`
- 原有 VPN Gate 每小时任务继续运行，原订阅逻辑不改
- 私有自用源只在本机生成分类 provider，不写入公开仓库；本机定时任务负责刷新和合并
- `output/flclash-aggregate-status.json` 记录每个源的抓取方式、节点数和失败原因
- 失败保护要求最终快照至少有 200 个节点，低于阈值时不替换旧输出
- 发布前运行分类回归测试，并用 Mihomo `-t` 验证动态和扁平配置

## 本次交接范围

公开仓库只保存公开订阅源和聚合脚本。你本机的自用机场订阅没有写入仓库，已保留在 FlClash 本地聚合配置中。
