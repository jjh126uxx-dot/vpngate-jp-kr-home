# FlClash 节点聚合

这个仓库在保留原有 VPN Gate 每小时更新的同时，生成按国家分类的 FlClash/Mihomo 聚合订阅。

## 导入地址

动态聚合：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/flclash-aggregate.yaml`

扁平快照：`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/output/flclash-aggregate.yaml`

动态聚合适用于 FlClash/Mihomo，优先使用这个地址。扁平快照适用于只支持单文件节点列表的客户端。

## 分组

- `🧭 节点总控` 是规则出口，`MATCH` 已指向这里
- `🚀 自动选择` 是普通节点的延迟测速组
- `🌍 全部节点` 可以手动选择自动组或具体节点
- `🏠 住宅` 汇总住宅节点，再按国家细分，例如 `🏠 日本`、`🏠 香港`、`🏠 台灣`
- 普通国家按中国大陆、台灣、香港、澳门、日本、韩国等亚太顺序开始，随后是欧洲、美洲、中东和非洲
- 每个普通国家入口内部第一项是 `自动选择`，仅对该国的 `[CC]` 节点测速并选择低延迟节点，其后可手动选择具体节点
- 住宅分类和原有住宅测速组保持原样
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
