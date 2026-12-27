# FlClash 节点聚合

这个仓库在保留原有 VPN Gate 每小时更新的同时，生成按国家分类的 FlClash/Mihomo 聚合订阅。

## 导入地址（已更新，请以全量内嵌聚合为准）

**当前主推（全量节点内嵌，含私有源自内嵌节点、零漏节点、无后台乱跳的自动选择）：**
- 最实时首选（RAW 直连）：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`
- 国内加速首选 jsDelivr（官方 CDN）：`https://cdn.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
- 备用加速（jsDelivr Cloudflare 线路）：`https://testingcf.jsdelivr.net/gh/jjh126uxx-dot/vpngate-jp-kr-home@main/cloud-aggregate.yaml`
- GitHub RAW 直连：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/cloud-aggregate.yaml`

以下两个为早期分发的完整聚合入口，保留兼容；现在与主入口逐字相同，同一次原子发布：
- 完整聚合旧入口：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/flclash-aggregate.yaml`
- 完整聚合旧 output 入口：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/output/flclash-aggregate.yaml`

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
- 本机只读检查原始订阅，原地址、自动更新开关和 24 小时周期不变
- 后台统一构建全部大聚合入口及 `providers/*.yaml`，同一次原子提交发布
- GitHub Actions 定时重新抓取公开源、运行测试、核心预检、零漏和国家证据审计；默认只验证，不覆盖本机已实测的云端成品
- 原有 VPN Gate 每小时任务继续运行；轻量 `vpngate-jp-kr.yaml` 独立更新，不与完整聚合混用
- 私有自用源只发布节点内容，不公开它的订阅 URL；断线时使用最近成功节点快照
- `output/flclash-aggregate-status.json` 记录每个源的抓取方式、节点数和失败原因
- 失败保护要求最终快照至少有 200 个节点，低于阈值时不替换旧输出
- 发布前运行分类回归测试，并用 Mihomo `-t` 验证动态和扁平配置

## 本次交接范围

公开仓库只保存公开订阅源和聚合脚本。你本机的自用机场订阅没有写入仓库，已保留在 FlClash 本地聚合配置中。
